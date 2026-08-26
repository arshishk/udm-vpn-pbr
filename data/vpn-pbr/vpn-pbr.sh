#!/bin/bash
# vpn-pbr — send inbound WireGuard-VPN-server traffic out through a chosen UniFi VPN client.
#
# WHAT PROBLEM THIS SOLVES
# ------------------------
# A UniFi gateway can host a WireGuard *server* (so you can reach your LAN while
# travelling) and it can also be a *client* of a commercial VPN such as NordVPN.
# What its UI does not readily offer is joining those two: taking the traffic that
# arrives on the WireGuard server interface and pushing it back out through one of
# the VPN client tunnels. Doing that by hand means marking packets so that UniFi's
# own policy-routing rules pick them up, and NAT-ing them onto the VPN tunnel.
#
# HOW UNIFI POLICY ROUTING ACTUALLY WORKS (the mechanism we hook into)
# -------------------------------------------------------------------
# Linux picks a routing table using "ip rules". UniFi creates, for each VPN client
# it manages, a routing table containing a `default` route out of that tunnel, plus
# an `ip rule` that says "if a packet carries firewall mark M, use table T".
# You can see this yourself on the gateway:
#
#     ip rule show                 # e.g. "3000: from all fwmark 0x6a0000/0x7e0000 lookup 201"
#     ip route show table 201      # e.g. "default dev wgclt4"
#
# So the entire trick is: stamp mark M onto packets arriving on the WireGuard server
# interface, and UniFi's existing plumbing routes them out of the tunnel for us.
# We never create routes or ip rules ourselves — we only set marks. That is
# deliberate: routes and rules are UniFi's to manage, and fighting it over them is
# how people end up with unexplainable routing after a firmware update.
#
# WHY THE MARK IS DISCOVERED, NOT HARD-CODED
# ------------------------------------------
# The mark value is not a property of the tunnel; it is assigned by UniFi and it
# can change (new routing table after a reconnect, reordered policies, a config
# push). A hard-coded mark is therefore a rule that silently stops matching. This
# script reads the mark back out of `ip rule`/`ip route` every time it applies, and
# the watchdog re-applies whenever the discovered mark stops agreeing with what is
# installed. See resolve_mark().
#
# WHY EVERYTHING LIVES IN DEDICATED CHAINS
# ----------------------------------------
# Rules are placed in our own chains (VPNPBR_*) and each built-in chain gets a
# single jump into ours, tagged with an iptables comment. Two reasons:
#   1. ORDERING BY CONSTRUCTION. The "don't touch LAN traffic" exemptions must be
#      evaluated *before* the marking rule, otherwise LAN-bound packets get marked
#      and are sent to the VPN table. Inside a private chain the order is just the
#      order we append, with no -I/-A position arithmetic to get wrong.
#   2. CLEAN REMOVAL. Teardown is "delete the tagged jumps, flush and drop our
#      chains" — it cannot leave half of a previous configuration behind, which is
#      what makes switching VPNs safe to do repeatedly.
#
# ======================================================================
# DRY-RUN AND EXECUTE: HOW THEY ARE GUARANTEED TO BE THE SAME
# ======================================================================
# `--dry-run` must print precisely the commands that `execute` would run — a
# preview you cannot trust is worse than no preview, because it invites you to
# approve something other than what happens. Two structural properties make the
# two modes provably equal, rather than equal-by-careful-maintenance:
#
#   PROPERTY 1 — ONE CHOKE POINT.
#   Every mutating command in this script goes through emit(). There is exactly one
#   `if dry-run` in the whole program, inside emit(). Dry-run prints from the SAME
#   argument vector ("$@") that execute hands to the command, so there is no second
#   rendering path that could drift out of step with the real one. Nothing else in
#   the script may invoke iptables/ip6tables/systemctl directly; test/run-tests.sh
#   mechanically greps for violations, so a future edit that bypasses emit() fails
#   the suite rather than silently breaking the guarantee.
#
#   PROPERTY 2 — THE COMMAND SEQUENCE NEVER BRANCHES ON A PROBE.
#   This is the subtle half. Consider the tempting idiom "check whether the rule is
#   present (-C), and insert it only if it is missing". Execute mutates as it goes,
#   so a later check sees the effect of an earlier command; dry-run does not mutate,
#   so it does not. The two modes would take different branches and print/run
#   different commands. Therefore this script contains NO -C or -L probes in the
#   mutation path. Instead it is written unconditionally:
#       delete-then-insert   (instead of check-then-insert)
#       create-then-flush    (instead of check-then-create)
#   ignoring failures of the delete/create. The emitted sequence is then a pure
#   function of: the configuration, the discovered mark, and the tagged rules
#   already present when the run starts. All three are read identically in both
#   modes — discovery and the rule listing are read-only, and the listing is read
#   before the first mutation — so the sequences cannot differ.
#
#   (Health checking, in healthy(), DOES use -C probes. That is fine and separate:
#   it is read-only, it emits nothing, and its result decides whether to re-apply,
#   not what to emit.)
#
# Subcommands: list | use <iface> | apply | clear | status | watch | install | uninstall
# Global flags: -n | --dry-run     (or set VPN_PBR_DRYRUN=1)
set -uo pipefail

TAG=vpnpbr
# These two are overridable purely so the test suite can run the real script
# against stub commands in a temporary directory. In production nothing sets them.
BASE=${VPN_PBR_BASE:-/data/vpn-pbr}
SERVICE=${VPN_PBR_SERVICE:-/etc/systemd/system/vpn-pbr.service}
HOOK=${VPN_PBR_HOOK:-/data/on_boot.d/25-vpn-pbr.sh}
CONF="$BASE/config"
STATE="$BASE/state"
DRYRUN=${VPN_PBR_DRYRUN:-0}
FORCE=0
# 1 = interleave explanatory comments into the preview. Off by default and OFF for
# every internal preview, which is not a style choice — see the warning above
# explain().
EXPLAIN=${VPN_PBR_EXPLAIN:-0}
# 1 means "this apply is the watchdog polling", 0 means "a human asked for it".
# The only thing it changes is whether the disable flag `clear` writes is honoured:
# the watchdog must obey it, a human running `apply`/`use` is explicitly overriding
# it. cmd_watch sets it as a prefix on its own subshell; the environment form exists
# so the test suite can drive the watchdog's behaviour without a live loop.
APPLY_FROM_WATCHDOG=${VPN_PBR_FROM_WATCHDOG:-0}
# 1 = nobody is watching this process's output. Set for `watch` (the systemd service)
# just before load_config, and inherited by the apply subshell it spawns.
#
# WHY THIS EXISTS SEPARATELY FROM APPLY_FROM_WATCHDOG. Log suppression must apply to
# the unattended 30-second loop and NEVER to a human at a terminal — a human typing
# `vpn-pbr apply` to find out what is wrong must not be met with silence because the
# service already logged the explanation hours ago. APPLY_FROM_WATCHDOG alone cannot
# express that: it is set only as a prefix on cmd_apply's subshell, so the watchdog's
# OWN process — which is where reload_config and the config validators run, every pass
# — still reads 0. Deriving one flag from the subcommand covers both.
UNATTENDED=${VPN_PBR_FROM_WATCHDOG:-0}

# ---- chains we own -------------------------------------------------------------
#
# These are BASE names. Each is realised on disk as <base>_A or <base>_B, and a
# rebuild always constructs the unused slot and then swaps the jump to it. See
# "WHY TWO SLOTS" below — it is the difference between a rebuild that is invisible
# and a rebuild that briefly deanonymises the operator.
PRE_CHAIN=VPNPBR_PRE     # mangle PREROUTING: exemptions, then mark, then save mark
OUT_CHAIN=VPNPBR_OUT     # mangle OUTPUT:     restore mark for locally-generated packets
FWD_CHAIN=VPNPBR_FWD     # filter FORWARD:    leak guard ("kill switch")
FWD6_CHAIN=VPNPBR_FWD6   # filter FORWARD:    IPv6 leak guard, IPv6-aware exemptions
MSS_CHAIN=VPNPBR_MSS     # mangle FORWARD:    optional TCP MSS clamping

# ======================================================================
# WHY TWO SLOTS (A/B), AND WHY REBUILDS NEVER TOUCH THE LIVE CHAIN
# ======================================================================
# An adversarial review of the first implementation reproduced two leaks, both
# caused by rebuilding rules in place. They are worth recording because the code
# looked obviously correct and the tests all passed.
#
#   LEAK 1 — teardown before construction. cmd_apply called clear_all() and then
#   rebuilt. Measured on the real command sequence: the guard's FORWARD jump was
#   deleted at mutation 4 and reinstated at mutation 35; the marking jump was
#   deleted at mutation 1 and reinstated at mutation 47, out of 54. Each mutation is
#   a separate fork+exec of iptables committing against UniFi's large ruleset. For
#   that whole window a packet from the travelling laptop carried no mark, so it
#   missed every fwmark rule and matched the catch-all `32766: from all lookup
#   201.eth8` — leaving via the home WAN, source-NATed to the home public address,
#   TLS handshake and SNI included. Nothing dropped, nothing logged, and the run
#   ended by printing "applied". Every re-apply did this, and the watchdog's entire
#   job is to re-apply.
#
#   LEAK 2 — flushing a chain that is still referenced. ensure_chain() did `-N` then
#   `-F`. In the degraded state (tunnel down, so resolve_mark keeps failing) the
#   watchdog re-entered apply_killswitch every 30 seconds forever, and each entry
#   flushed VPNPBR_FWD while `FORWARD -i wgsrv1 -j VPNPBR_FWD` still pointed at it.
#   For the next seven mutations the chain held no DROP, so traffic fell off its end
#   and out the WAN. Precisely while the tunnel was down — the only time the guard
#   matters — the guard was opened for a moment every 30 seconds, indefinitely.
#
# THE INVARIANT THAT FIXES BOTH: a jump from a built-in chain must only ever point
# at a COMPLETE chain, and must never be absent while a replacement is prepared.
# So a rebuild:
#   1. builds the whole new chain in the unused slot, where nothing references it;
#   2. inserts the jump to the new slot at position 1 (both jumps briefly coexist —
#      harmless, since first match wins and both chains are complete);
#   3. deletes the jump to the old slot;
#   4. flushes and deletes the now-unreferenced old slot.
# At no instant is there a gap, and no live chain is ever flushed.
#
# AND THE REBUILD USUALLY DOES NOT HAPPEN AT ALL: the desired content of each chain
# is compared against the live content first, and an identical chain is left
# completely untouched. That is what makes the watchdog's 30-second poll free of
# mutations, which is what closes LEAK 2 for good rather than merely narrowing it.
#
# This comparison does NOT break the dry-run guarantee. Both the live content and
# the live slot are read from ONE snapshot of iptables-save taken before the first
# mutation, so the emitted sequence remains a pure function of (config, mark,
# snapshot) — identical in both modes. See load_snapshot().

# ---- configuration defaults (override in $CONF) --------------------------------
#
# WHY THESE LIVE IN A FUNCTION INSTEAD OF BEING PLAIN ASSIGNMENTS
# ---------------------------------------------------------------
# The watchdog runs for weeks inside a single invocation and re-sources $CONF on
# every pass, so that editing the file takes effect without anyone having to know
# the service also needs restarting. Plain top-level assignments run exactly once,
# at startup. That means sourcing the file again can only ever ADD or OVERWRITE
# settings — it can never take one away. A setting the operator DELETES from the
# config therefore keeps its last-sourced value forever.
#
# The review reproduced the damage: delete `KILLSWITCH=0` from the config expecting
# the leak guard to come back, and it never does. The watchdog keeps the stale 0 in
# memory for as long as the process lives, `status` reports "killswitch: 0", and the
# operator is told the watchdog will repair something it has no intention of
# repairing. Re-running set_defaults() immediately before each source makes a reload
# behave exactly like a fresh process, which is the only behaviour anyone can
# predict from reading the config file alone.
set_defaults() {
WGSRV=wgsrv1                                            # inbound server interface(s), space-separated
                                                        # (e.g. "wgsrv1 tlprt0" to include Teleport)
VPN_IFACE=""                                            # chosen outbound VPN client interface
                                                        # destinations that must NOT go out the VPN.
                                                        # 224.0.0.0/4 keeps LAN service discovery
                                                        # (mDNS/Bonjour) working over the tunnel.
BYPASS_NETS="192.168.0.0/16 10.0.0.0/8 172.16.0.0/12 224.0.0.0/4"
                                                        # IPv6 equivalents: unique-local, link-local
                                                        # and multicast. Your LAN's globally-routable
                                                        # prefix is discovered automatically, because
                                                        # your ISP delegates it and it can change.
BYPASS_NETS6="fc00::/7 fe80::/10 ff00::/8"
MARK_OVERRIDE=""                                        # e.g. 0x6a0000/0x7e0000 to skip discovery
KILLSWITCH=1                                            # 1 = drop would-be leaks (see apply_killswitch)
BLOCK_IPV6=1                                            # 1 = refuse to forward IPv6 from the tunnel
MSS_CLAMP=0                                             # 1 = clamp TCP MSS to path MTU
WATCH_INTERVAL=30                                       # seconds between watchdog health checks
RESOLVE_NAMES=1                                         # 1 = reverse-DNS tunnel endpoints in `list`
PTR_TIMEOUT=2                                           # seconds per reverse-DNS lookup
USE_UNIFI_NAMES=1                                       # 1 = read UI labels from the Network DB
MONGO_PORT=27117                                        # UniFi Network's MongoDB port
MONGO_TIMEOUT=5                                         # seconds before giving up on the DB
                                                        # What counts as a VPN client interface.
                                                        # `tunovpnc` is first-hand evidence that
                                                        # guessing names is unsafe: a real UDM SE on
                                                        # 5.1.26 names its OpenVPN client `tunovpnc2`,
                                                        # which an earlier `tun[0-9]+` pattern missed
                                                        # entirely, hiding a usable tunnel from `list`.
                                                        # `list` therefore ALSO reports any interface
                                                        # with a UniFi routing policy regardless of
                                                        # name, so a naming scheme we have not seen
                                                        # cannot make a tunnel invisible again.
CANDIDATE_RE='^(wgclt|tunovpnc|ovpnc|ovpn|vti|tun)[0-9]+$'
                                                        # Set to 1 ONLY if your VPN client
                                                        # interface is named in a way
                                                        # CANDIDATE_RE does not recognise. It
                                                        # turns the refusal below into a
                                                        # warning, so read that refusal first.
ALLOW_NON_VPN_IFACE=0
                                                        # 1 = also set UniFi's bit-16
                                                        # blackhole selector on our mark,
                                                        # so a dropped tunnel fails closed
                                                        # at the ROUTING layer as well as
                                                        # at our FORWARD guard. See the
                                                        # note above resolve_mark().
UNIFI_FAILCLOSED_BIT=0
                                                        # Set by the validators below
                                                        # when they reject a value, so
                                                        # `status` can always report it
                                                        # even after the log has gone
                                                        # quiet. Cleared here, so a
                                                        # corrected config clears them.
CANDIDATE_RE_REJECTED=""
WATCH_INTERVAL_REJECTED=""
BOOLS_REJECTED=""
}

# WATCH_INTERVAL reaches `sleep` directly, and `sleep` refuses a value that is not a
# number. The review reproduced what that costs: with WATCH_INTERVAL=30s (a natural
# thing to type) every `sleep` fails instantly, its status is never checked, and the
# watchdog becomes a spin loop that re-applies the whole rule set as fast as the CPU
# allows — on a router, with UniFi's firewall being rewritten each time. Validate it
# where it is read, not where it is used, so one check covers every caller.
CONF_INTERVAL_MIN=5
CONF_INTERVAL_FALLBACK=30
# THE WARNINGS ARE SAID ONCE, BECAUSE THIS RUNS ON EVERY WATCHDOG PASS.
# cmd_watch calls reload_config each interval (so a config edit takes effect without a
# restart), and reload_config calls both validators. Unguarded, a single bad value
# printed its explanation every WATCH_INTERVAL for ever — the exact journal flood Round 6
# fixed for the permanent apply states, reintroduced one layer down. Measured at
# WATCH_INTERVAL=5: four full explanations in thirteen seconds.
#
# Suppressing a warning is only safe if the operator can still find out, so each
# validator also records what it rejected in a *_REJECTED variable that `status` prints
# unconditionally. The journal stops repeating; the truth stays available on demand.
validate_interval() {
    case "${WATCH_INTERVAL:-}" in
        ''|*[!0-9]*)
            WATCH_INTERVAL_REJECTED=${WATCH_INTERVAL:-'(empty)'}
            if warn_changed interval "${WATCH_INTERVAL:-}"; then
                warn "invalid WATCH_INTERVAL '${WATCH_INTERVAL:-}' (must be whole seconds); using $CONF_INTERVAL_FALLBACK"
            fi
            WATCH_INTERVAL=$CONF_INTERVAL_FALLBACK ;;
        *)  if [ "$WATCH_INTERVAL" -lt "$CONF_INTERVAL_MIN" ]; then
                WATCH_INTERVAL_REJECTED=$WATCH_INTERVAL
                if warn_changed interval "$WATCH_INTERVAL"; then
                    warn "WATCH_INTERVAL=$WATCH_INTERVAL is below the ${CONF_INTERVAL_MIN}s floor; using $CONF_INTERVAL_MIN"
                fi
                WATCH_INTERVAL=$CONF_INTERVAL_MIN
            else
                clear_warned_key interval
            fi ;;
    esac
    return 0
}

# CANDIDATE_RE STOPPED BEING COSMETIC AND NOBODY REVALIDATED IT.
#
# It began life as a display filter: which interfaces `list` bothers to show. Getting
# it wrong hid a row. It is now also the safety interlock behind vpn_iface_sane() —
# the single test standing between the operator and routing their traffic out of the
# WAN — and a setting that became load-bearing was never given the validation a
# load-bearing setting needs. It is overridable from the config file, so an operator
# widening it to reveal an unrecognised tunnel is doing an ordinary, documented thing.
#
# Two failure modes, in opposite directions, both reproduced by the review:
#
#   * EMPTY. `grep -qE ""` matches EVERY string — an empty pattern is the "match
#     anything" pattern, not the "match nothing" one. So CANDIDATE_RE='' makes every
#     interface on the box pass the VPN check, including eth8. The interlock is not
#     merely weakened, it is inverted: it now approves precisely what it exists to
#     refuse, silently, and the result reports HEALTHY.
#
#   * MALFORMED. An unbalanced bracket makes grep exit 2 on every call, which is not
#     "no match" but "I could not answer". vpn_iface_sane() reads that as a refusal,
#     so every apply refuses for ever and the gateway never comes up at all.
#
# Both are validated here, at the point of reading, so one check covers every caller —
# the same reasoning as validate_interval() above. The positive test is the important
# one: a pattern is only acceptable if it still REJECTS the names we know must be
# rejected. Checking that it compiles proves nothing about whether it is safe.
CANDIDATE_RE_FALLBACK='^(wgclt|tunovpnc|ovpnc|ovpn|vti|tun)[0-9]+$'
validate_candidate_re() {
    local bad="" n rc
    if [ -z "${CANDIDATE_RE:-}" ]; then
        bad="it is empty, and an empty pattern matches EVERY interface name"
    else
        printf 'x\n' | grep -qE "$CANDIDATE_RE" >/dev/null 2>&1; rc=$?
        if [ "$rc" -gt 1 ]; then
            bad="it is not a valid extended regular expression (grep exited $rc)"
        else
            # Must still refuse the things it exists to refuse. eth8 is the operator's
            # actual WAN; br0 and lo stand in for "a bridge" and "anything at all".
            for n in eth8 br0 lo; do
                if printf '%s\n' "$n" | grep -qE "$CANDIDATE_RE" >/dev/null 2>&1; then
                    bad="it matches '$n', which is not a VPN client interface"
                    break
                fi
            done
            # ...and the mirror-image test, which the list above cannot make.
            #
            # Rejecting eth8/br0/lo proves the pattern is not too WIDE. Nothing there
            # proves it is not too NARROW, and a pattern matching nothing passes that
            # check perfectly — while producing the total outage this function's own
            # comment claims to validate against, because vpn_iface_sane() then refuses
            # every interface and no apply ever succeeds. It is an easy value to write
            # by accident: this file is sourced as shell, so an unquoted
            #     CANDIDATE_RE=^(wgclt|tunovpnc)[0-9]+$
            # is subject to globbing and history-free but very real quoting slips.
            #
            # The operator's own selected interface is the sharpest available probe: if
            # the pattern does not match the tunnel they have actually chosen, it cannot
            # do its job whatever else is true of it. VPN_IFACE is set by the time
            # load_config's `. "$CONF"` returns, and is empty on a fresh install, where
            # there is nothing to check and nothing to break.
            if [ -z "$bad" ] && [ -n "${VPN_IFACE:-}" ] &&
               ! printf '%s\n' "$VPN_IFACE" | grep -qE "$CANDIDATE_RE" >/dev/null 2>&1; then
                bad="it does not match your own VPN_IFACE ($VPN_IFACE), so every apply would refuse"
            fi
        fi
    fi
    [ -z "$bad" ] && { clear_warned_key candidate_re; return 0; }
    # Said once per distinct bad value, and always visible in `status` regardless —
    # see the note above validate_interval(). This runs on every watchdog pass.
    CANDIDATE_RE_REJECTED="${CANDIDATE_RE:-'(empty)'} ($bad)"
    if warn_changed candidate_re "${CANDIDATE_RE:-}"; then
        warn "CANDIDATE_RE is unsafe: $bad."
        warn "It decides which interfaces this tool will agree to route your traffic out of,"
        warn "so an unsafe value could send every packet out your WAN in the clear. Falling"
        warn "back to the built-in pattern; your CANDIDATE_RE in $CONF is NOT in effect."
    fi
    CANDIDATE_RE=$CANDIDATE_RE_FALLBACK
    return 1
}

# THE BOOLEANS, AND WHY THE KILL SWITCH IS VALIDATED FAIL-CLOSED.
#
# Every boolean here is tested with `[ "$X" = 1 ]`, so anything that is not exactly the
# character 1 means OFF. That is fine for a value the operator typed as 0, and quietly
# catastrophic for one they typed as `true`, `yes`, `on`, or `1 ` with a trailing space
# — all of which a reasonable person writes into a config file, and all of which mean
# "on" in ordinary English. KILLSWITCH=true therefore installed NO leak guard at all,
# and because the guard was then absent from the desired rule set as well as from the
# firewall, healthy() was satisfied and `status` printed HEALTHY over an unprotected
# gateway. The operator had explicitly asked to fail closed and was silently failing open.
#
# So an unrecognised value is not passed through and is not an error: it is resolved in
# the SAFE direction. For KILLSWITCH and BLOCK_IPV6 that is 1 (protect), because the
# cost of guessing wrong is "my internet stopped" rather than "I browsed from home for
# three days". For MSS_CLAMP and UNIFI_FAILCLOSED_BIT it is 0, because those add
# behaviour rather than protection and the conservative reading is "do less". In every
# case the operator is told, once, exactly what was substituted.
validate_bools() {
    local v val safe
    for v in KILLSWITCH:1 BLOCK_IPV6:1 MSS_CLAMP:0 UNIFI_FAILCLOSED_BIT:0 ALLOW_NON_VPN_IFACE:0 RESOLVE_NAMES:1; do
        safe=${v#*:}; v=${v%%:*}
        eval "val=\${$v:-}"
        case "$val" in
            0|1) clear_warned_key "bool_$v"; continue ;;
        esac
        if warn_changed "bool_$v" "$val"; then
            warn "$v='$val' is not 0 or 1. Treating it as $safe, which is the safe direction"
            warn "for this setting — but it is a guess: set it to 0 or 1 in $CONF to be sure."
        fi
        BOOLS_REJECTED="$BOOLS_REJECTED $v='$val'->$safe"
        eval "$v=\$safe"
    done
    return 0
}

# The config is sourced as shell, which means a syntax error does NOT stop the
# script: bash abandons the source at the offending line and carries on with
# whatever it had already set. The review reproduced the consequence — an unclosed
# quote in BYPASS_NETS silently discarded every later setting, and the tool then
# applied rules built from BUILT-IN DEFAULTS while logging "applied" and reporting
# HEALTHY. Silently protecting something other than what the operator configured is
# the worst possible outcome for a file whose whole job is to say what to protect.
#
# So: check it parses first, and never run on a broken one.
config_is_valid() { [ -r "$CONF" ] || return 0; bash -n "$CONF" 2>/dev/null; }

# THE LAST-KNOWN-GOOD COPY, AND WHY REFUSING TO RUN WAS THE WRONG ANSWER AT BOOT.
#
# The first version simply exited 2 on a broken config. That is right when a human
# typed the command — they see the error and fix it. It is badly wrong on the boot
# path, where nobody is watching: udm-boot runs the hook, the hook runs this script,
# the script exits 2, and the gateway comes up with NO unit, NO watchdog and NO leak
# guard. "Refuse to act on a config I cannot read" quietly became "forward the
# traveller's traffic straight out of the home WAN", which is the exact outcome this
# tool exists to prevent. Refusing is fail-CLOSED for a person and fail-OPEN for a
# router.
#
# So every successful parse leaves a copy at $CONF.good, and a broken config falls
# back to it — loudly, and recording the fact in the state file so `status` says so.
# Note what this deliberately does NOT do: fall back to built-in DEFAULTS. Defaults
# would protect something other than what the operator configured, silently, which is
# the original sin above. The last good file is the operator's own intent, merely
# stale by one edit.
CONF_GOOD="$BASE/config.good"
CONF_SOURCE=""                 # which file the running settings came from
load_config() {
    set_defaults
    CONF_SOURCE=""
    if [ -r "$CONF" ] && config_is_valid; then
        # shellcheck disable=SC1090
        . "$CONF"
        CONF_SOURCE=$CONF
        validate_interval
        validate_candidate_re
        validate_bools
        save_good_config
        return 0
    fi
    [ -r "$CONF" ] || { validate_interval; validate_bools; return 0; }   # no config at all: defaults are correct

    printf '[vpn-pbr] ERROR: %s has a shell syntax error:\n' "$CONF" >&2
    bash -n "$CONF" 2>&1 | sed 's/^/    /' >&2
    command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.err -- "config syntax error in $CONF"

    if [ -r "$CONF_GOOD" ] && bash -n "$CONF_GOOD" 2>/dev/null; then
        printf '[vpn-pbr] Falling back to the last known-good config (%s) so the leak\n' "$CONF_GOOD" >&2
        printf '[vpn-pbr] guard still comes up. Your most recent edit is NOT in effect.\n' >&2
        command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.err -- "using last known-good config; edit to $CONF was NOT applied"
        set_defaults
        # shellcheck disable=SC1090
        . "$CONF_GOOD"
        CONF_SOURCE=$CONF_GOOD
        validate_interval
        validate_candidate_re
        validate_bools
        return 0
    fi

    printf '[vpn-pbr] No usable %s either. Refusing to run: continuing would apply\n' "$CONF_GOOD" >&2
    printf '[vpn-pbr] built-in defaults instead of your settings. Fix the file and retry.\n' >&2
    command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.err -- "config syntax error and no known-good fallback; refused to run"
    exit 2
}

# Only rewrite the good copy when it would actually change, so a healthy watchdog
# does not rewrite /data every poll for the life of the gateway.
save_good_config() {
    [ "$DRYRUN" = 1 ] && return 0
    [ -r "$CONF" ] || return 0
    cmp -s "$CONF" "$CONF_GOOD" 2>/dev/null && return 0
    mkdir -p "$BASE" 2>/dev/null || return 0
    cp -f "$CONF" "$CONF_GOOD.tmp.$$" 2>/dev/null && mv -f "$CONF_GOOD.tmp.$$" "$CONF_GOOD" 2>/dev/null
    rm -f "$CONF_GOOD.tmp.$$" 2>/dev/null
    return 0
}

# The watchdog's reload. Same defaults-then-source discipline as load_config, but it
# NEVER exits: this runs inside a service with Restart=always, so exiting on a bad
# edit turns a typo into a crash loop in which nothing is watching the firewall.
# Returns non-zero to mean "kept the previous settings", which the caller reports
# once rather than every poll.
reload_config() {
    if [ -r "$CONF" ] && config_is_valid; then
        set_defaults
        # shellcheck disable=SC1090
        . "$CONF"
        CONF_SOURCE=$CONF
        validate_interval
        validate_candidate_re
        validate_bools
        save_good_config
        return 0
    fi
    if [ ! -r "$CONF" ]; then          # deleted config: defaults are the honest answer
        set_defaults; CONF_SOURCE=""; validate_interval; validate_bools; return 0
    fi
    return 1
}

# NOTE: load_config is NOT called here. It is called after argument parsing, near the
# bottom of this file, for two reasons that both caused bugs when it ran here:
#   1. validate_interval calls warn(), which is defined further down. Calling it from
#      here ran a function that did not exist yet.
#   2. --dry-run is parsed at the bottom, so at this point DRYRUN still reflects only
#      the environment. save_good_config would therefore write $CONF.good during a
#      `--dry-run` invocation, breaking "dry-run leaves no trace anywhere".

# Resolved at runtime by resolve_mark()
MARK="" MASK="" TABLE=""
# Set by sync_chain / read by desired_hooks. Declared here because `set -u` makes an
# unset variable a fatal error, and several paths (KILLSWITCH=0, the degraded branch)
# legitimately never call sync_chain at all.
SYNC_TARGET="" HOOK_MATCHES="" DESIRED=""
# Set by sync_chain when a netfilter command was refused, read by sync_all to decide
# whether retiring the previous rules is safe. See the note at the end of sync_all.
SYNC_FAILED=0
LIVE_FWD="" LIVE_FWD6="" LIVE_PRE="" LIVE_OUT="" LIVE_MSS="" LIVE_NAT=""

# ---- logging -------------------------------------------------------------------
# Everything human-facing goes to stderr, so that stdout carries ONLY the emitted
# commands in dry-run mode. That makes `vpn-pbr --dry-run apply > script.sh` a
# usable thing to do, and it is what lets the test suite compare the two modes.
# Logs also go to syslog/journald so the watchdog's history survives the session:
#   journalctl -t vpn-pbr        (or: journalctl -u vpn-pbr)
# A DRY RUN MUST NOT WRITE TO THE AUDIT TRAIL. The review reproduced why this is
# structural rather than a matter of remembering a guard at each call site: two of
# the nine log() calls had no `[ "$DRYRUN" = 1 ] ||` in front of them, so
# `--dry-run clear` recorded "all vpn-pbr rules removed" in journald while removing
# nothing. An operator abroad, reconstructing the timeline from `journalctl -t
# vpn-pbr` — the command status() itself points them at — would conclude the rules
# came down at that moment and go hunting somewhere else entirely. Putting the check
# inside log() means the next forgotten guard is harmless.
log()  {
    if [ "$DRYRUN" = 1 ]; then printf '[vpn-pbr] (dry-run, not performed) %s\n' "$*" >&2; return 0; fi
    printf '[vpn-pbr] %s\n' "$*" >&2
    command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -- "$*"
    return 0
}
warn() { printf '[vpn-pbr] WARN: %s\n' "$*" >&2; command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.warning -- "WARN: $*"; }
die()  { printf '[vpn-pbr] ERROR: %s\n' "$*" >&2; command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.err -- "ERROR: $*"; exit 1; }

# Annotations in dry-run output for the few effects that are not commands (writing
# the config file, writing the systemd unit). Prefixed with '#' so that piping the
# dry-run output into a shell remains valid.
note() { [ "$DRYRUN" = 1 ] && printf '# %s\n' "$*"; return 0; }

# An explanatory heading in the preview, printed only with --explain.
#
# WHY THIS MUST DEFAULT TO OFF, AND WHY EVERY INTERNAL PREVIEW FORCES IT OFF.
#
# `cmd_apply` decides whether the gateway is already correct by running the whole
# planner in preview mode and asking one question: was the output EMPTY? `healthy()`
# does the same. That is the mechanism that makes an unchanged gateway cost zero
# netfilter commands per watchdog poll instead of rebuilding the firewall every thirty
# seconds. A comment is still output. So if these headings were emitted during those
# internal previews, the plan would never be empty, the tool would conclude it was
# permanently out of date, and it would rewrite UniFi's firewall on every pass for the
# life of the gateway — the exact failure this project has already had twice, arriving
# this time through a documentation feature. Both internal call sites therefore pass
# EXPLAIN=0 explicitly, and this is the comment that says why.
#
# The '#' prefix matters for a second reason: it is what keeps the preview pipeable
# into a shell, and what lets the dry-run/execute equality test strip annotations
# without being able to hide a real divergence (emit() never produces a '#' line).
explain() {
    [ "$EXPLAIN" = 1 ] && [ "$DRYRUN" = 1 ] || return 0
    # A spacer before a heading only, so a paragraph reads as a paragraph rather than
    # as a list of unrelated remarks. It is an EMPTY COMMENT ('#'), not an empty line,
    # and that is deliberate: every byte this function produces must start with '#',
    # because that is the single property the dry-run/execute equality test relies on
    # to strip annotations without being able to hide a real divergence. A bare blank
    # line would survive `grep -v '^#'` and land in the compared command list.
    case "$1" in ===*|'HOW TO READ'*) printf '#\n' ;; esac
    printf '# %s\n' "$*"
    return 0
}

# =============================================================================
# THE CHOKE POINT — the only place in this script that decides print vs execute
# =============================================================================

# Render an argument vector as a copy-pasteable command line. printf's %q quotes
# exactly what the shell would need to reproduce each argument, so the printed line
# is an unambiguous representation of "$@" rather than a lossy join.
argv_str() { printf '%q ' "$@" | sed 's/ $//'; }

emit() {
    if [ "$DRYRUN" = 1 ]; then
        argv_str "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

# ---- waiting for the xtables lock ----------------------------------------------
#
# iptables serialises on /run/xtables.lock, and WITHOUT -w it does not wait: it
# prints "Another app is currently holding the xtables lock" and exits 4. UniFi
# reloads its own firewall regularly, so on a busy gateway a command failing for
# this reason is ordinary, not exotic. The review reproduced the damage: lose the
# single command that installs the new guard jump and the code cheerfully deletes
# the OLD jump straight afterwards, leaving FORWARD with no guard at all while the
# run prints "applied" and exits 0.
#
# -w is therefore necessary, but assuming it is accepted is the same mistake that
# produced the --log-level defect, and here the blast radius is total: if this
# iptables rejects -w, EVERY command fails. So it is probed once, read-only, before
# any mutation. Both modes run the identical probe at the identical point, so the
# emitted sequence stays a pure function of the same inputs and the dry-run
# guarantee is untouched.
IPT_WAIT=${VPN_PBR_IPT_WAIT:-5}
IPT_WAIT_ARGS=()
IPT_WAIT_PROBED=0
IPT_WAIT_WARNED=0
detect_ipt_wait() {
    # Re-probe when the last attempt concluded -w is unavailable. The watchdog lives
    # for weeks inside ONE process, so a single transient failure at start-up — the
    # probe runs early in boot, exactly when UniFi is rebuilding its firewall — used
    # to strip -w from every command for the life of the gateway, permanently turning
    # an ordinary lock collision into a failed apply. A probe that SUCCEEDED needs no
    # repeat: -w does not stop being supported.
    if [ "$IPT_WAIT_PROBED" = 1 ] && [ ${#IPT_WAIT_ARGS[@]} -gt 0 ]; then return 0; fi
    IPT_WAIT_PROBED=1
    if iptables -w "$IPT_WAIT" -n -L OUTPUT >/dev/null 2>&1; then   # READ-ONLY PROBE
        IPT_WAIT_ARGS=(-w "$IPT_WAIT")
    else
        IPT_WAIT_ARGS=()
        # Warn ONCE per process, not once per re-probe. The re-probe above runs on every
        # load_snapshot, i.e. several times per watchdog pass, forever — so warning here
        # unconditionally meant four log lines and four logger execs every 30 seconds for
        # the life of the gateway, burying everything else in the journal.
        if [ "$IPT_WAIT_WARNED" = 0 ]; then
            IPT_WAIT_WARNED=1
            warn "this iptables does not accept '-w': commands cannot wait for the xtables lock."
            warn "A concurrent UniFi firewall reload may then make one fail. vpn-pbr detects a"
            warn "failed command and refuses to retire the rules it was replacing, so the result"
            warn "is a stale ruleset that is retried, never a chain left without its guard."
        fi
    fi
    return 0
}
ipt()  { emit iptables  ${IPT_WAIT_ARGS[@]+"${IPT_WAIT_ARGS[@]}"} "$@"; }
# Returns 0 when ip6tables is absent: there is nothing to do, and that is not a
# failure. Reporting it as one would make sync_all treat every IPv4-only gateway as
# a half-applied state and refuse to retire anything, forever.
ipt6() { command -v ip6tables >/dev/null 2>&1 || return 0
         emit ip6tables ${IPT_WAIT_ARGS[@]+"${IPT_WAIT_ARGS[@]}"} "$@"; }
sysd() { emit systemctl "$@"; }

# ---- small state file (survives reboots; used for telemetry + watchdog checks) --
state_get() { [ -r "$STATE" ] && sed -n "s/^$1=//p" "$STATE" | tail -n1; }
state_num() { local v; v=$(state_get "$1"); printf '%s' "${v:-0}"; }   # never empty, so $(( )) is safe

# state_set REPORTS FAILURE, and that matters more than it looks.
#
# The `disabled` flag is the entire mechanism that stops the watchdog undoing
# `vpn-pbr clear`. If /data is full or has been remounted read-only — both real
# states on a router that has been up for months — the old version silently threw
# the write away and returned success. The operator, abroad and cut off, ran the
# documented escape hatch, was told "all vpn-pbr rules removed", and the watchdog
# put every rule back 30 seconds later because the flag never landed. A failure to
# persist has to be loud, and cmd_clear has to treat it as fatal.
#
# The early return on an unchanged value is not an optimisation for its own sake:
# the degraded watchdog wrote four keys every poll, forever, which is a write to
# flash every 30 seconds for the life of the gateway.
state_set() {
    [ "$DRYRUN" = 1 ] && return 0            # dry-run leaves no trace anywhere
    local k=$1 v=$2 tmp="$STATE.tmp.$$"
    [ "$(state_get "$k")" = "$v" ] && return 0
    if ! mkdir -p "$BASE" 2>/dev/null; then
        warn "cannot create $BASE — state key '$k' not persisted"
        return 1
    fi
    # RUN THE COMPOUND, THEN TEST $?. `if ! { ...; } > "$tmp"` looks equivalent and is
    # not: when the REDIRECTION fails, bash does not propagate that through `!`, so the
    # branch never fired and this function reported success on an unwritable /data —
    # silently defeating the whole point of making it fail loudly. Verified:
    #     bash -c 'if ! { echo x; } > /nope/f 2>/dev/null; then echo FIRED; fi'   -> nothing
    #     bash -c '{ echo x; } > /nope/f 2>/dev/null; echo $?'                    -> 1
    { [ -r "$STATE" ] && grep -v "^$k=" "$STATE"; printf '%s=%s\n' "$k" "$v"; } > "$tmp" 2>/dev/null
    if [ $? -ne 0 ] || [ ! -f "$tmp" ]; then
        rm -f "$tmp" 2>/dev/null
        warn "cannot write $STATE (full or read-only /data?) — state key '$k' not persisted"
        return 1
    fi
    if ! mv -f "$tmp" "$STATE" 2>/dev/null; then
        rm -f "$tmp" 2>/dev/null
        warn "cannot replace $STATE (full or read-only /data?) — state key '$k' not persisted"
        return 1
    fi
    return 0
}

# =============================================================================
# SAY IT ONCE — suppressing explanations that would otherwise repeat for ever
# =============================================================================
# Several conditions in this tool are PERMANENT rather than transient: a typo in
# WGSRV names an interface that will never appear; a tunnel the operator disabled in
# the UI stays disabled; a VPN_IFACE that is not a VPN interface stays wrong. In every
# one of those, cmd_apply installs what it can, returns failure, and the watchdog
# calls it again on the next poll — for ever, by design, because the alternative is
# giving up on a gateway that might recover.
#
# Each of those states also prints a six-to-ten line explanation, and warn() writes
# BOTH to stderr (journald, since this runs as a systemd service) and to a forked
# `logger`. At the default 30-second interval that is roughly 40,000 journal records a
# day saying the same thing. The harm is not disk: it is that `status` signs off by
# telling the operator to run
#
#     journalctl -t vpn-pbr --no-pager | tail -40
#
# and those forty lines are five copies of one paragraph. The single line that would
# explain the real problem — the leak guard dropping traffic, an xtables lock refusal
# — has already scrolled out of the window. The diagnostic advice the tool gives is
# defeated by the tool's own output.
#
# WHY A SHELL VARIABLE CANNOT DO THIS. The obvious fix is a once-per-process flag, and
# this file already uses that pattern (SNAP_WARNED, MARK_NOMASK_WARNED). It does not
# work here, because the watchdog deliberately runs each apply in a SUBSHELL:
#
#     if ( APPLY_FROM_WATCHDOG=1 cmd_apply ); then
#
# so any variable the apply sets dies with the pass that set it, and the next pass
# starts with a clean slate. The state file is the only thing that outlives a subshell,
# which is why this is written through state_set rather than a variable.
#
# The signature argument is what keeps this from being a mute button. We remember not
# merely THAT we warned but WHAT we warned about, so a condition that changes — a
# different missing interface, a different tunnel — speaks up again immediately.
#
# TWO RULES LEARNED THE HARD WAY, BOTH FROM DEFECTS THIS MECHANISM CAUSED IN THE ROUND
# THAT INTRODUCED IT. Suppression is a sharp tool: every bug in it takes the form of a
# true and important thing not being said.
#
#   1. IT MUST NEVER REACH A HUMAN. The state file is shared between the watchdog
#      service and the operator's interactive shell, so the service's first pass burned
#      the key and from then on `vpn-pbr apply`, typed by a traveller trying to work out
#      why they had no internet, printed NOTHING AT ALL and exited 1. A silent failing
#      command is worse than a noisy one. Suppression now applies only when nobody is
#      watching — see UNATTENDED.
#
#   2. RE-ARMING MUST NOT DEPEND ON A FULLY SUCCESSFUL APPLY. clear_warned() used to be
#      the only way back, and it was reachable only when everything succeeded. So on a
#      gateway with a permanently absent WGSRV interface — the tool's own advertised
#      "wgsrv1 tlprt0" configuration, once Teleport is switched off — no apply could
#      ever reach it, every key latched for the life of the state file (which survives
#      reboots and `uninstall`), and a tunnel that dropped, recovered and dropped again
#      was announced exactly once, for ever. Each key is now cleared when ITS OWN
#      condition stops being true, independently of the rest of the apply.
#
# Nothing is hidden by this: `status` reads live state and always describes the
# current condition in full, whether or not the log has repeated it.
warn_changed() {                     # <key> <signature>; 0 = caller should print
    [ "$DRYRUN" = 1 ] && return 0    # a preview explains everything, every time
    [ "$UNATTENDED" = 1 ] || return 0 # a human always gets the full explanation
    local prev
    prev=$(state_get "warned_$1")
    [ "$prev" = "$2" ] && return 1
    state_set "warned_$1" "$2"
    return 0
}

# Re-arm ONE condition, at the point that condition stops being true. This is the
# routine path; clear_warned() below is the belt-and-braces sweep on full success.
clear_warned_key() {                 # <key>
    [ -n "$(state_get "warned_$1")" ] && state_set "warned_$1" ""
    return 0
}

# The keys a successful APPLY is entitled to re-arm — and deliberately not all of them.
#
# The config validators' keys are NOT here, and that is the point. Whether CANDIDATE_RE
# is safe has nothing to do with whether an apply succeeded, so letting a good apply
# clear that key made the validator warn again on the very next config reload, settling
# into a permanent two-per-recovery cycle instead of the once it promised. Each key
# belongs to whoever can actually observe its condition ending: apply-state keys are
# swept here, and each validator clears its own key when its value becomes valid.
WARNED_KEYS="wgsrv_missing nonvpn ks0_down transient unresolved unreadable_policy wgsrv_empty"
clear_warned() {
    local k
    for k in $WARNED_KEYS; do clear_warned_key "$k"; done
    return 0
}

# =============================================================================
# MUTUAL EXCLUSION — why a tool with one user needs a lock
# =============================================================================
# There are always at least two writers: the operator, and the watchdog running as
# a service. The review reproduced the collision. Both processes read the same
# iptables snapshot; the watchdog rebuilds into slot A and hooks FORWARD to it; the
# operator's process, still holding the older snapshot, concludes slot A is
# unreferenced and runs `-F VPNPBR_FWD_A` — flushing a chain FORWARD now jumps into.
# For the eight or nine execs it takes to refill that chain the leak guard is empty,
# so traveller traffic falls off its end and leaves via the home WAN. That is LEAK 2
# again, reached by a route the A/B slot design cannot close, because the design
# assumes one writer.
#
# The lock is taken BEFORE the snapshot is read: a plan computed from a snapshot
# that another writer can invalidate is precisely the bug.
#
# flock(1) is used when present and a directory is used otherwise. We have no
# evidence about what util-linux ships on UniFi OS 5.1.26, and assuming a binary
# exists is the same mistake that produced the `--log-level` defect — so the
# fallback is not hypothetical politeness, it is the same lesson applied.
# WHERE THE LOCK LIVES MATTERS AS MUCH AS THE LOCK ITSELF.
#
# It used to live in $BASE, i.e. /data — the one filesystem on a UniFi gateway that
# SURVIVES a reboot. A power cut during an apply therefore left a lock directory
# behind that no living process owned, and after the reboot the PID recorded inside it
# had very likely been reused by an unrelated process, so the `kill -0` liveness test
# answered "someone is still working" and every subcommand waited and then refused —
# including `clear`, the escape hatch, and including on every subsequent boot. A lock
# is per-boot state, so it belongs on a per-boot filesystem: /run is tmpfs and is
# emptied at boot. $BASE remains the fallback for a system without a writable /run,
# and the age check below is what makes that fallback recoverable.
LOCK_DIR_BASE=/run
[ -d "$LOCK_DIR_BASE" ] && [ -w "$LOCK_DIR_BASE" ] || LOCK_DIR_BASE=$BASE
LOCK=${VPN_PBR_LOCK:-$LOCK_DIR_BASE/vpn-pbr.lock}
LOCK_HELD=0
LOCK_WAIT=${VPN_PBR_LOCK_WAIT:-15}
LOCK_STALE_MIN=${VPN_PBR_LOCK_STALE_MIN:-5}   # minutes after which a lock dir is junk
LOCK_MODE=${VPN_PBR_LOCK_MODE:-auto}          # auto | flock | mkdir
release_lock() {
    [ "$LOCK_HELD" = 1 ] || return 0
    LOCK_HELD=0
    # ONLY REMOVE A LOCK WE STILL OWN. The age-based staleness check can hand our
    # directory to another process while we are still running (a long apply behind a
    # busy xtables lock, say). If we then blindly rm -rf on exit we delete THAT
    # process's lock, and a third process walks straight in — the two writers the lock
    # exists to prevent, produced by the lock itself. The PID file settles ownership.
    if [ -d "$LOCK.d" ] && [ "$(cat "$LOCK.d/pid" 2>/dev/null)" = "$$" ]; then
        rm -rf "$LOCK.d" 2>/dev/null
    fi
    return 0
}
take_lock() {
    # A dry run mutates nothing, so it needs no lock — and must not be able to block
    # behind a watchdog pass, since previewing is the thing an operator does when
    # something is already wrong.
    [ "$DRYRUN" = 1 ] && return 0
    [ "$LOCK_HELD" = 1 ] && return 0
    mkdir -p "$BASE" 2>/dev/null || true

    # WHICH MECHANISM, AND WHY IT IS SELECTABLE. `auto` uses flock(1) when it exists
    # and the directory fallback otherwise. It is overridable because (a) the fallback
    # is the path we have the least evidence about — nobody knows yet what util-linux
    # UniFi OS 5.1.26 ships — so the test suite has to be able to exercise it on a
    # machine that does have flock, and (b) if a firmware turns out to ship a flock
    # that misbehaves, an operator can pin the other mechanism without editing code.
    if [ "$LOCK_MODE" = flock ] || { [ "$LOCK_MODE" = auto ] && command -v flock >/dev/null 2>&1; }; then
        # Test writability with an ORDINARY redirection first, then exec.
        #
        # `exec 9>"$LOCK" 2>/dev/null` looks like it silences only the exec. It does
        # not: `exec` with no command applies its redirections to the CURRENT SHELL,
        # permanently — so that spelling sent every subsequent warn(), die() and
        # diagnostic in the process to /dev/null. The test suite caught it as "the
        # operator is told why" failing with completely empty stderr, which on a real
        # gateway would have meant a silent tool. Append mode, because truncating a
        # lock file another process is holding is pointless and confusing.
        if ! : >>"$LOCK" 2>/dev/null; then
            warn "cannot create $LOCK; proceeding without a lock"
            return 0
        fi
        exec 9>>"$LOCK"
        if flock -w "$LOCK_WAIT" 9; then LOCK_HELD=1; trap release_lock EXIT; return 0; fi
        warn "another vpn-pbr operation held the lock for more than ${LOCK_WAIT}s; refusing to run"
        warn "concurrently — two writers can flush a chain that is still in use (a leak)."
        return 1
    fi

    # Fallback: mkdir is atomic on every POSIX filesystem. The PID file lets us
    # distinguish "someone is working" from "someone was killed mid-run", which
    # otherwise wedges the watchdog forever.
    local waited=0 owner
    while ! mkdir "$LOCK.d" 2>/dev/null; do
        owner=$(cat "$LOCK.d/pid" 2>/dev/null || printf '')
        if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
            warn "removing stale lock left by dead process $owner"
            rm -rf "$LOCK.d" 2>/dev/null
            continue
        fi
        # AGE, AS WELL AS LIVENESS. A PID is only 15 bits of identity on some kernels
        # and is reused freely, so "that PID is alive" does not mean "that process is
        # the one that took this lock" — after a reboot it almost certainly is not. No
        # legitimate operation here runs for minutes, so a lock directory older than
        # LOCK_STALE_MIN is junk regardless of what its PID file says.
        if [ -n "$(find "$LOCK.d" -maxdepth 0 -mmin "+$LOCK_STALE_MIN" 2>/dev/null)" ]; then
            warn "removing lock directory older than ${LOCK_STALE_MIN} minutes (PID ${owner:-unknown})"
            rm -rf "$LOCK.d" 2>/dev/null
            continue
        fi
        waited=$((waited + 1))
        if [ "$waited" -gt "$LOCK_WAIT" ]; then
            warn "another vpn-pbr operation has held the lock for ${LOCK_WAIT}s; refusing to run"
            warn "concurrently — two writers can flush a chain that is still in use (a leak)."
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" > "$LOCK.d/pid" 2>/dev/null
    LOCK_HELD=1
    trap release_lock EXIT
    return 0
}

# =============================================================================
# Discovery (read-only: identical in both modes, which is why the modes agree)
# =============================================================================

# Discovery reads two big dumps. They are cached for the duration of one operation,
# for two reasons:
#
#  1. SPEED. `list` asks about every interface, and the real gateway has around
#     forty (seven VLAN bridges, switch0.N, eth0-eth10, eth10.N, tunnels). Without
#     a cache that is forty full dumps of every route in every table.
#  2. CONSISTENCY. resolve_mark reads the route dump and then the rule dump, and it
#     pairs a table found in the first with a mark found in the second. The two are
#     two separate `ip` execs, so this is a NARROW WINDOW, not an atomic snapshot —
#     UniFi can reprovision between them. Caching them for the operation makes the
#     window as small as it can be made without a kernel-level transaction, which
#     does not exist for this: one pair of reads per operation instead of one pair
#     per interface.
#
#     An earlier version of this comment claimed the two dumps were "one snapshot",
#     which was wrong twice over. It overstated the guarantee, and it was not even
#     delivered on the watchdog path: `load_caches` is called lazily from inside
#     `$(discover_tables_for_iface ...)` and `$(rule_mark_for_table ...)`, both of
#     which are COMMAND SUBSTITUTIONS, i.e. subshells whose variables die with them.
#     `cmd_list`/`cmd_apply`/`cmd_status` each call `load_caches` in their own shell
#     first so the subshells inherit a populated cache; `healthy()` — the function
#     the watchdog runs thousands of times a day — did not, so on exactly the path
#     where a UniFi reprovision is most likely to land, the table and its mark came
#     from two separate `ip` execs seconds apart. `healthy()` now loads them too.
#
# The cache is invalidated at the start of each operation, and on every iteration of
# the watchdog loop, because that loop lives for weeks inside a single invocation.
ROUTE_CACHE="" RULE_CACHE="" CACHE_LOADED=0
WG_CACHE="" WG_CACHE_LOADED=0
invalidate_caches() {
    CACHE_LOADED=0; ROUTE_CACHE=""; RULE_CACHE=""
    WG_CACHE_LOADED=0; WG_CACHE=""
    NETS6_LOADED=0; NETS6_CACHE=""
}
load_caches() {
    [ "$CACHE_LOADED" = 1 ] && return 0
    ROUTE_CACHE=$(ip -4 -o route show table all 2>/dev/null)
    RULE_CACHE=$(ip rule show 2>/dev/null)
    CACHE_LOADED=1
}

# `wg show all endpoints` answers for every interface in ONE call, as
# "<iface>\t<pubkey>\t<endpoint>". Asking per-interface instead meant one `wg`
# process per candidate; this is the same snapshot discipline used for routes.
load_wg_cache() {
    [ "$WG_CACHE_LOADED" = 1 ] && return 0
    WG_CACHE_LOADED=1
    command -v wg >/dev/null 2>&1 || return 0
    WG_CACHE=$(wg show all endpoints 2>/dev/null)
}

# Every routing table (other than main) that carries a default route out of $1.
# One pass over every table is cheaper and less fragile than enumerating table ids.
#
# Note `$1 == "default"`: a table whose only entry is `blackhole default` — what
# UniFi leaves when a client is down or its own kill switch engages — must NOT count
# as usable, and that line begins with "blackhole", not "default". Marking traffic
# into a blackholed table would silently discard it.
# A multipath default route is printed across CONTINUATION lines:
#     default proto static table 178.wgclt4
#         nexthop via 10.5.0.1 dev wgclt4 weight 1
#         nexthop via 10.5.0.2 dev wgclt4 weight 1
# so a line-at-a-time scan finds `default` with no `dev` on it and the tunnel is
# reported USABLE=no — `use` then refuses to select a perfectly healthy tunnel. The
# `-o` form folds each route onto a single line, which makes the existing field scan
# correct for both shapes with no parser branching. (The route cache is read only by
# this function, so the flag change is local in effect.)
discover_tables_for_iface() {
    load_caches
    printf '%s\n' "$ROUTE_CACHE" | awk -v ifc="$1" '
        $1 == "default" {
            dev = ""; tbl = "main"
            for (i = 2; i <= NF; i++) {
                if ($i == "dev")   dev = $(i+1)
                if ($i == "table") tbl = $(i+1)
            }
            if (dev == ifc && tbl != "main") print tbl
        }' | awk '!seen[$0]++'
}

# The firewall mark that UniFi uses to select routing table $1, as printed by
# `ip rule` — either "0x6a0000/0x7e0000" or a bare "0x6a0000" when the mask is full.
# NOT every rule that mentions the table will carry OUR traffic.
#
# The old version took the fwmark from the first `ip rule` line mentioning the table
# and ignored every other selector on it. A rule such as
#     32510: from 192.168.9.0/24 iif eth6 fwmark 0x120000/0x7e0000 lookup 178.wgclt4
# would hand back 0x120000, we would stamp that mark on traffic arriving on wgsrv1,
# and the rule could not match it — the packet falls through to the catch-all
# `32766: from all lookup <WAN table>` and leaves via the home WAN. Worse, the tool
# then reports HEALTHY, because from its point of view everything it intended to
# install is installed. A mark that cannot possibly select the table is not a usable
# answer, so we would rather fail resolution and take the documented degraded path
# (guard installed, keep retrying) than adopt a confident wrong one.
#
# WHY THIS IS AN ALLOWLIST AND NOT A BLOCKLIST.
#
# The first version listed the selectors it knew were dangerous — `not`, `iif`,
# `oif`, `dport`, `sport`, `ipproto`, `tun_id` — and accepted anything else. iproute2
# has fourteen selectors (`ip rule help`), so that list silently accepted six of
# them, and one of the six is not hypothetical on this firmware: the operator's own
# captured `ip rule show` (test/stubs/ip, verbatim device output) contains five
# destination-scoped rules such as
#     32500:  from all to 198.51.100.206 dport 51820 lookup 201.eth8
# so UniFi demonstrably encodes destinations into ip rules. A destination-scoped
# Traffic Route through the tunnel would publish
#     32508:  from all to 100.64.0.0/10 fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4
# which the blocklist adopted verbatim. We would then stamp 0x6a0000 on every packet
# from wgsrv1, only the packets bound for 100.64.0.0/10 would match, and the rest
# would fall through to the WAN catch-all — while `status` printed HEALTHY. Turning
# the kill switch off (the documented way to recover from being cut off) converts
# that from "no internet" into "browsing from the home IP", the exact outcome this
# tool exists to prevent.
#
# A blocklist is wrong in principle here: it fails OPEN on anything its author did
# not think of, including selectors iproute2 has not shipped yet. The allowlist below
# accepts one exact shape — `<prio>: from all fwmark <M> lookup <T>`, optionally with
# a trailing protocol field — and rejects everything else, so an unfamiliar rule fails
# resolution and we take the documented degraded path (guard installed, keep retrying)
# rather than adopting a confident wrong answer.
#
# WHY THE TRAILING FIELD IS SPELLED BOTH WAYS.
#
# The first version of this allowlist wrote that optional field as `protocol`, because
# that is the keyword you TYPE (`ip rule add ... protocol static`, and `ip rule help`
# lists `[ protocol PROTO ]`). It is not what iproute2 PRINTS. Upstream ip/iprule.c:
#
#     print_string(PRINT_ANY, "protocol", " proto %s", ...)
#
# print_string's second argument is the key used in JSON output (`ip -j rule show`)
# and the third is the plain-text format — so `ip rule show` emits ` proto static`
# while `ip -j rule show` emits `"protocol":"static"`. The allowlist reads plain text,
# so the `protocol` spelling could never match: a rule carrying a protocol would be
# rejected, resolution would fail, and all steering would be lost. That is a fail-safe
# direction rather than a leak, but it is still a total outage from a typo.
#
# It is latent rather than active on this firmware. iprule.c only prints the field at
# all when `protocol && protocol != RTPROT_KERNEL`, and every one of the operator's
# 27 captured rules omits it — UniFi creates them without setting FRA_PROTOCOL. A
# firmware that started tagging its rules (entirely reasonable; it is how a daemon
# marks rules as its own) would break every install at once. Both spellings are
# accepted so that neither a firmware change nor an iproute2 change can do that.
rule_mark_for_table() {
    load_caches
    # `ip rule show` separates the priority from the selectors with a TAB, not a
    # space ("32508:<TAB>from all fwmark ..."), so the selector tests below have to
    # run on whitespace-normalised text. Matching on the raw line silently rejected
    # every rule on the real device's format — a fine example of why the fixtures in
    # test/stubs/ip were captured verbatim rather than retyped.
    # -F, because table names contain a dot ("178.wgclt4", "001.tunovpnc2") and a dot
    # is a regex metacharacter — without it, "lookup 001.tunovpnc2" would also match a
    # hypothetical "lookup 001Xtunovpnc2". Fixed-string matching costs nothing here.
    printf '%s\n' "$RULE_CACHE" | grep -Fw -- "lookup $1" | while IFS= read -r raw; do
        local line
        line=$(printf '%s' "$raw" | tr '\t' ' ' | sed 's/  */ /g')
        printf '%s' "$line" |
            grep -qE '^[0-9]+: from all fwmark [^ ]+ lookup [^ ]+( proto(col)? [^ ]+)?$' || continue
        printf '%s\n' "$line" | grep -o 'fwmark [^ ]*' | head -n1 | cut -d' ' -f2
    done | grep -v '^$' | head -n1
}

# "0x6a0000/0x7e0000" -> MARK=0x6a0000, MASK=0x7e0000
#
# A mark with NO mask used to default to MASK=0xffffffff, and that value then flowed
# into every rule that interpolates the mask. The review reproduced the damage:
#     -j CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0xffffffff
# in mangle OUTPUT — a whole-word overwrite on every packet the gateway originates,
# which clears UniFi's bit-16 blackhole selector and its entire policy field. That is
# precisely the hazard README section 1.6 claims this tool removed, reintroduced
# through a default. UniFi's policy field is the only part of the word that is ours,
# so an unmasked mark now falls back to that field rather than to "all bits".
#
# CANONICAL FORM IS LOAD-BEARING, NOT COSMETIC.
#
# One comparison in this tool is still an exact text match: the NAT rule in sync_all
# is looked for in `iptables-save` output with `grep -qxF`. `iptables-save` does not
# echo what you typed, it RE-RENDERS the rule from the kernel's binary form, and
# libxt_mark's renderer always prints `0x%x` (lowercase hex) and OMITS the mask when
# it is 0xffffffff. So a perfectly valid `MARK_OVERRIDE=0x6A0000/0x7E0000` — or a
# decimal one, or one with the full mask — produced a rule that could never match its
# own saved form. The review reproduced the cost on a real kernel: `status` printed
# "NOT HEALTHY" permanently on a gateway that was steering traffic correctly, and the
# watchdog rewrote the nat table and the state file every WATCH_INTERVAL forever —
# 2,880 flash writes a day, which is the exact wear failure mode the fast paths in
# state_set and save_good_config exist to avoid. (It never leaked: the insert
# precedes the delete, so the MASQUERADE rule is never absent.)
#
# Rather than teach the comparison to tolerate every equivalent spelling, normalise
# the input to the ONE spelling the kernel will render back at us. Discovery gets
# this right by accident (iproute2 also prints `0x%x`); MARK_OVERRIDE is the path a
# human types by hand, which is exactly why it needs the normalisation.
UNIFI_MARK_MASK=0x7e0000
MARK_FULL_MASK=0xffffffff
MARK_NOMASK_WARNED=0    # the no-mask explanation is once per process, not once per pass
# A number in any spelling bash's arithmetic accepts -> lowercase 0x form.
# Validated with a pattern FIRST: `$(( ))` on a non-number is a fatal arithmetic
# error in some bash builds, and a config file is operator input.
canon_mark() {
    case "$1" in
        0[xX]*)
            case "${1#0[xX]}" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
            printf '0x%x' "$(( $1 ))" ;;
        *)
            case "$1" in ''|*[!0-9]*) return 1 ;; esac
            # 10# forces base 10: a leading zero would otherwise be read as octal,
            # and `08` is not a valid octal number, so bash would abort outright.
            printf '0x%x' "$(( 10#$1 ))" ;;
    esac
}
split_mark() {
    MARK=${1%%/*}
    if [ "$1" = "$MARK" ]; then
        MASK=$UNIFI_MARK_MASK
        # Be honest about what is happening: UniFi published an EXACT-match rule
        # (no mask means all 32 bits must match), and we are deliberately choosing
        # not to satisfy it literally, because an unmasked CONNMARK --restore-mark in
        # mangle OUTPUT overwrites the whole mark word on every packet the gateway
        # originates — including UniFi's own bit-16 blackhole selector. Narrowing to
        # the policy field is the safe reading, but it IS a reinterpretation, and the
        # old advice ("write it as MARK/0x7e0000 to silence this") told the operator
        # to make our guess permanent, which would hide a genuine mismatch rather
        # than resolve it.
        #
        # ONCE PER PROCESS, not once per pass. split_mark is reached from
        # resolve_mark, which healthy() calls on EVERY watchdog pass — and a gateway
        # in this state is otherwise perfectly healthy, so it is a permanent steady
        # state, not a transient. warn() writes stderr (journald, since this runs as a
        # systemd service) AND forks `logger`, so six unguarded lines here cost 17,280
        # journal records and 17,280 process forks per day, for ever. The direct harm
        # is that `status` tells the operator to read `journalctl -t vpn-pbr | tail
        # -40`, and in this state those forty lines are seven copies of a warning they
        # have already read — the leak-guard DROP or the xtables-lock refusal they were
        # actually looking for has been pushed out of the window. This is the third
        # time this file has needed the same guard; see IPT_WAIT_WARNED and
        # SNAP6_WARNED. cmd_status resets the flag, because there a human is reading
        # and the warning is the entire point.
        if [ "$MARK_NOMASK_WARNED" = 0 ]; then
            MARK_NOMASK_WARNED=1
            warn "UniFi's rule for this table specifies mark $1 with NO mask, i.e. an exact"
            warn "32-bit match. vpn-pbr will mark only UniFi's policy field ($UNIFI_MARK_MASK),"
            warn "because writing all 32 bits would clobber UniFi's own routing bits."
            warn "If traffic is not being steered, this mismatch is the first thing to check:"
            warn "compare 'ip rule show' against 'vpn-pbr status', and set MARK_OVERRIDE in"
            warn "$CONF only once you know which of the two the kernel actually honours."
            warn "(this explanation is printed once per run; 'vpn-pbr status' repeats it)"
        fi
    else
        MASK=${1#*/}
    fi
    # Normalise to the kernel's own rendering — see the note above canon_mark. A
    # spelling we cannot parse is not silently accepted: it would flow into every
    # emitted rule, so the honest answer is to leave MARK empty and let the caller
    # take the degraded path (guard installed, keep retrying).
    local cm cs
    if cm=$(canon_mark "$MARK") && cs=$(canon_mark "$MASK"); then
        MARK=$cm MASK=$cs
    else
        warn "cannot parse the firewall mark '$1' as a number (expected 0x6a0000/0x7e0000)."
        warn "Check MARK_OVERRIDE in $CONF. Continuing WITHOUT a mark, which means the"
        warn "leak guard is installed but nothing is steered — traffic fails closed."
        MARK="" MASK=""
        return 1
    fi
}

# Sets MARK/MASK/TABLE for interface $1. Returns non-zero if UniFi has no
# policy-routing entry for that tunnel yet — which is a real and common state
# (the tunnel exists but nothing routes through it), not an error in this script.
# UniFi's own "if my table is gone, throw this away" bit, and why it is optional.
#
# Bit 16 (0x10000) sits just below the 6-bit policy field UniFi selects tunnels with,
# and exactly one ip rule in the entire system reads it:
#
#     32765:  from all fwmark 0x10000/0x10000 lookup 251.blackhole
#
# 251.blackhole contains `blackhole default`, so a packet reaching that rule is
# discarded by the routing layer. UniFi sets the bit on every packet it policy-routes:
# its marks are 0x6b0000/0x7f0000 and 0x1b0000/0x7f0000, one bit above the 0x6a0000 and
# 0x1a0000 the tunnel rules match on. So the bit means "this packet was deliberately
# steered; if its destination table has gone, do not quietly let it out of the WAN".
#
# THE MECHANISM WAS OBSERVED, NOT ASSUMED. Disabling the wgclt4 client in the UI and
# re-reading `ip rule show` showed UniFi withdrawing both of that tunnel's rules — the
# `iif wgclt4 goto` and the `fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4` — with every
# later rule renumbering up by two, and re-enabling restored them exactly. That is what
# makes rule 32765 reachable at all, and it is the difference between inference and
# evidence.
#
# Consequence for us: our mark carries no bit 16, so when the tunnel drops our traffic
# falls past 32765 to `32766: from all lookup 201.eth8` — the home WAN. The FORWARD
# DROP guard is the only thing standing in the way, and it is a single point of failure.
# Setting this option adds UniFi's routing-layer blackhole underneath it, using UniFi's
# own machinery, so a leak would have to defeat two independent mechanisms.
#
# DEFAULT OFF, deliberately. It changes what your packets carry, and a bug-fix round is
# not the place to change that behind the operator's back. Turning it on is one line in
# the config. Note the interaction with KILLSWITCH=0, which is the documented recovery
# for being cut off: with the bit set, a down tunnel would still blackhole your traffic
# at the routing layer even after you removed our guard. That recovery is not broken,
# because a genuinely unusable tunnel makes the marking be retired entirely (see
# tunnel_unusable) — no mark, no bit, no blackhole. But it is why the two settings have
# to be understood together rather than separately.
# How many consecutive unreadable-policy passes still count as "transient". At the
# default 30s interval this is two and a half minutes, comfortably longer than a UniFi
# reprovision and far shorter than an operator's patience. See the bounded preserve
# branch in sync_all() for why an unbounded version was a trap rather than a kindness.
RESOLVE_FAIL_BUDGET=${VPN_PBR_RESOLVE_FAIL_BUDGET:-5}
UNIFI_BLACKHOLE_BIT=0x10000
resolve_mark() {
    local iface=$1 t m
    if [ -n "$MARK_OVERRIDE" ]; then
        split_mark "$MARK_OVERRIDE" || return 1
        TABLE="override(config)"; add_failclosed_bit; return 0
    fi
    for t in $(discover_tables_for_iface "$iface"); do
        m=$(rule_mark_for_table "$t")
        if [ -n "$m" ]; then split_mark "$m" || return 1; TABLE=$t; add_failclosed_bit; return 0; fi
    done
    MARK="" MASK="" TABLE=""
    return 1
}

# Both MARK and MASK, or neither. The mask is what tells netfilter which bits of the
# 32-bit word this rule owns; setting the bit in MARK without widening MASK would ask
# the kernel to write a bit it has just been told not to touch, and the write would be
# silently dropped — the worst kind of no-op, because every diagnostic would show the
# intended value in the config and the rule would carry the old one.
add_failclosed_bit() {
    [ "${UNIFI_FAILCLOSED_BIT:-0}" = 1 ] || return 0
    [ -n "$MARK" ] && [ -n "$MASK" ] || return 0
    MARK=$(printf '0x%x' "$(( MARK | UNIFI_BLACKHOLE_BIT ))")
    MASK=$(printf '0x%x' "$(( MASK | UNIFI_BLACKHOLE_BIT ))")
    return 0
}

# The IPv6 prefixes that are on-link on this gateway — in practice, your LAN.
#
# Why this is discovered instead of configured: an IPv6 LAN prefix is delegated by
# your ISP, and it changes. Hard-coding it would mean that the day your prefix
# rotates, IPv6 access to your own LAN from the tunnel starts being dropped, with no
# obvious connection to the cause. Connected routes in the main table are the
# authoritative answer to "what is local", so we ask them.
# CACHED FOR THE LIFE OF ONE OPERATION, like the routing snapshot and for the same
# reason. This is a LIVE read, and it feeds guard6_spec, which feeds DESIRED, which
# feeds the convergence marker digest. Read afresh each time, it made the IPv6 guard's
# content a fourth input that could change BETWEEN the preview and the execute — or
# even between the plan pass and the apply pass inside one cmd_apply — so the digest
# could differ from the rules actually written. One read per operation removes that.
NETS6_CACHE="" NETS6_LOADED=0
discover_local_nets6() {
    if [ "$NETS6_LOADED" = 1 ]; then printf '%s' "$NETS6_CACHE"; return 0; fi
    NETS6_LOADED=1
    NETS6_CACHE=$(discover_local_nets6_uncached)
    printf '%s' "$NETS6_CACHE"
}
discover_local_nets6_uncached() {
    ip -6 route show table main 2>/dev/null | awk '
        $1 == "default"        { next }
        $1 ~ /^(fe80|ff00)/    { next }      # already covered by BYPASS_NETS6
        $1 ~ /::\// && (/proto kernel/ || /scope link/) { print $1 }
    ' | awk '!seen[$0]++'
}

# =============================================================================
# Human-readable tunnel identification
#
# THE PROBLEM THIS SOLVES: `wgclt4` tells you nothing about which NordVPN server or
# country a tunnel goes to. The evidence that this matters: the operator's own notes
# said "identify the client you want by the 10.5.0.6 address", and by the time we
# looked, 10.5.0.6 had become a DIFFERENT interface (wgclt6, not wgclt4) because
# clients had been removed and re-added. Interface numbers are not stable identities,
# so `list` needs to show something a human recognises.
#
# Three sources, most authoritative first:
#   1. LABEL_<iface> in the config file — you typed it, so it wins outright.
#   2. Reverse DNS of the tunnel's WireGuard endpoint. Commercial providers encode
#      the location in the hostname (e.g. `us9876.nordvpn.com`), which is usually
#      more useful than whatever the UI field says.
#   3. The raw endpoint address, if it has no PTR record.
# =============================================================================

# The WireGuard endpoint (remote address:port) of interface $1, if it is WireGuard.
# OpenVPN interfaces have no equivalent here and fall back to LABEL_ or nothing.
iface_endpoint() {
    command -v wg >/dev/null 2>&1 || return 1
    local ep
    # Preferred: one snapshot of every interface. "(none)" is what wg prints for a
    # peer that has never handshaked, and it is not an address.
    load_wg_cache
    # `wg show all endpoints` names the interface ONLY on the first line of each
    # block; later peers of the same interface are just "<pubkey>\t<endpoint>".
    # Observed on the device (keys shortened to placeholders — a public key is a stable
    # device identifier, and even a prefix of one is partially correlatable):
    #     wgsrv1  <peerkey-A>=  192.0.2.9:43540
    #             <peerkey-B>=  (none)              <-- still wgsrv1, no name column
    #             <peerkey-C>=  192.0.2.9:48646     <-- still wgsrv1
    #     wgclt4  <peerkey-D>=  198.51.100.103:51820
    # So the interface has to be carried forward while scanning, rather than matched
    # on field 1. Keying on field 1 happens to work for VPN *clients*, which have a
    # single peer, but it silently ignores every peer after the first.
    ep=$(printf '%s\n' "$WG_CACHE" | awk -v want="$1" '
        NF >= 3 { cur = $1; peer_ep = $3 }
        NF == 2 { peer_ep = $2 }
        NF >= 2 && cur == want && peer_ep != "(none)" { print peer_ep; exit }')
    [ -n "$ep" ] && { printf '%s' "$ep"; return 0; }

    # Next: the per-interface machine-readable form, "<pubkey>\t<endpoint>".
    ep=$(wg show "$1" endpoints 2>/dev/null | awk 'NF >= 2 && $2 != "(none)" { print $2; exit }')
    [ -n "$ep" ] && { printf '%s' "$ep"; return 0; }
    # Fallback: parse the human-readable dump. This exists because the `endpoints`
    # sub-command was an assumption, whereas this format has been observed directly on
    # UniFi OS 5.1.26:
    #     peer: d2dzcnYxLXBlZXItcGhvbmUAAAAAAAAAAAAAAAAAAAA=
    #       endpoint: 192.0.2.9:48646
    # Only ever called for client interfaces, which have a single peer, so taking the
    # first endpoint is unambiguous. (A *server* interface has one peer per travelling
    # device, which is why servers are never passed here.)
    ep=$(wg show "$1" 2>/dev/null | awk '/^[[:space:]]*endpoint:/ { print $2; exit }')
    [ -n "$ep" ] && { printf '%s' "$ep"; return 0; }
    return 1
}

# Reverse-DNS an address, bounded in time. A resolver that is slow or unreachable
# must not turn `list` into a 30-second wait, so the lookup is wrapped in a timeout
# when one is available and simply skipped if it fails.
ptr_of() {
    local ip=${1%:*}                       # strip :port
    [ -n "$ip" ] || return 1
    if command -v timeout >/dev/null 2>&1; then
        timeout "$PTR_TIMEOUT" getent hosts "$ip" 2>/dev/null | awk '{ print $2; exit }'
    else
        getent hosts "$ip" 2>/dev/null | awk '{ print $2; exit }'
    fi
}

# Config variables are shell identifiers, so an interface name containing a dot or
# dash (eth10.2) must be sanitised before being used to build one.
label_var() { printf 'LABEL_%s' "$(printf '%s' "$1" | tr -c 'A-Za-z0-9_' '_')"; }

# The name YOU typed in the UniFi UI, read from the Network application's database.
#
# The mapping lives in the `networkconf` collection, whose documents carry both
# `name` (the UI label) and `wireguard_interface` (e.g. wgclt4). Confirmed by listing
# that collection's field names on the device.
#
# TWO DELIBERATE CONSTRAINTS:
#  1. The projection selects ONLY name and wireguard_interface. The same documents
#     also contain `x_wireguard_private_key`. Never widen this to a bare find() — a
#     diagnostic that prints secrets is a diagnostic nobody can safely paste.
#  2. One query for every interface, cached, and only ever from `list`. The watchdog
#     must never depend on the database being up: a controller that is restarting
#     would otherwise stall the loop that protects against leaks.
UNIFI_NAMES="" UNIFI_NAMES_LOADED=0
load_unifi_names() {
    [ "$UNIFI_NAMES_LOADED" = 1 ] && return 0
    UNIFI_NAMES_LOADED=1
    [ "$USE_UNIFI_NAMES" = 1 ] || return 0
    command -v mongo >/dev/null 2>&1 || return 0
    # find({}) rather than a filter keeps this free of $-expressions, which would
    # need shell escaping and are an easy place to introduce a quoting bug.
    local q='db.networkconf.find({},{_id:0,name:1,wireguard_interface:1}).forEach(function(d){ if (d.wireguard_interface && d.name) print(d.wireguard_interface + "\t" + d.name) })'
    if command -v timeout >/dev/null 2>&1; then
        UNIFI_NAMES=$(timeout "$MONGO_TIMEOUT" mongo --quiet --port "$MONGO_PORT" ace --eval "$q" 2>/dev/null)
    else
        UNIFI_NAMES=$(mongo --quiet --port "$MONGO_PORT" ace --eval "$q" 2>/dev/null)
    fi
}

unifi_name_for_iface() {
    load_unifi_names
    printf '%s\n' "$UNIFI_NAMES" | awk -F'\t' -v i="$1" '$1 == i { print $2; exit }'
}

iface_label() {
    local ifc=$1 v val ui ep host loc=""
    v=$(label_var "$ifc")
    val=${!v:-}
    if [ -n "$val" ]; then printf '%s' "$val"; return 0; fi

    ui=$(unifi_name_for_iface "$ifc")

    # The UI label and the endpoint's hostname answer different questions — "which
    # one did I set up" versus "where will I appear to be" — so when both exist, show
    # both. On this gateway three tunnels share one public key and differ only by
    # endpoint, so the location is not redundant with the name.
    if [ "$RESOLVE_NAMES" = 1 ]; then
        ep=$(iface_endpoint "$ifc")
        if [ -n "$ep" ]; then
            host=$(ptr_of "$ep")
            loc=${host:-$ep}
        fi
    fi

    if [ -n "$ui" ] && [ -n "$loc" ]; then printf '%s (%s)' "$ui" "$loc"; return 0; fi
    if [ -n "$ui" ];  then printf '%s' "$ui";  return 0; fi
    if [ -n "$loc" ]; then printf '%s' "$loc"; return 0; fi
    printf '%s' '-'
}

iface_exists() { ip link show dev "$1" >/dev/null 2>&1; }
iface_up()     { ip link show dev "$1" 2>/dev/null | head -n1 | grep -qE 'state (UP|UNKNOWN)'; }
# The egress device from an `ip route get` answer — the ONLY field that says where the
# packet actually leaves by.
#
# This used to be `printf '%s' "$line" | grep -qw "$VPN_IFACE"` against the whole
# answer, and on this device that is not the same question. UniFi names its routing
# tables `<id>.<iface>` — `178.wgclt4`, `001.tunovpnc2` — and `.` is a non-word
# character to `grep -w`, so `wgclt4` is a whole-word match inside `table 178.wgclt4`.
# An answer of `dev eth8 table 178.wgclt4` therefore passed: the mark selected the
# tunnel's TABLE, the packet left by the WAN, and `status` printed "OK — a marked
# forwarded packet is routed out wgclt4" over a live leak. Because the table is named
# after the interface the two are nearly always both present, which is exactly why the
# wrong test looked right. It also removes a second hazard: `grep -w "$VPN_IFACE"`
# treated the interface name as a regular expression.
route_dev() {                        # <ip route get output> -> "wgclt4", or empty
    printf '%s' "$1" | sed -n 's/.*[[:space:]]dev[[:space:]]\([^[:space:]]*\).*/\1/p' | head -n1
}


# A plausible address of a PEER on $1's subnet — used only by the read-only steering
# probe in `status`, which needs a source address to make the kernel perform an
# input-path route lookup (`ip route get ... iif <dev> from <src>`; `iif` without
# `from` is rejected outright).
#
# "Plausible" is genuinely all that is required, and it is worth saying why rather
# than reaching for something cleverer. What the probe measures is which ip RULE the
# kernel walks to, and the rules that decide our traffic are `from all` — the source
# address is not what selects them. It matters only that the lookup is an input-path
# one. A WireGuard server interface is conventionally the .1 of its subnet with peers
# above it, so the address one above (or one below, if we are already at .2) is a host
# the traveller's laptop plausibly holds. If the interface has no IPv4 address, or the
# kernel dislikes the result, the probe reports that it could not be run rather than
# quietly falling back to the weaker answer.
peer_address_on() {                  # <iface> -> "10.6.0.2", or empty
    local cidr addr last
    cidr=$(ip -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}' | head -n1)
    [ -n "$cidr" ] || return 0
    addr=${cidr%%/*}
    case "$addr" in *.*.*.*) ;; *) return 0 ;; esac
    last=${addr##*.}
    case "$last" in ''|*[!0-9]*) return 0 ;; esac
    if [ "$last" = 2 ]; then last=3; else last=2; fi
    printf '%s.%s' "${addr%.*}" "$last"
}

# =============================================================================
# Rule construction
#
# Note the shape of every helper below: unconditional. No -C, no -L, no "if
# present". That is PROPERTY 2 from the header — it is what makes the emitted
# sequence independent of what the commands themselves do, and therefore identical
# in dry-run and execute.
# =============================================================================

# Create the chain (a no-op failure if it already exists) and empty it.
# ---- one snapshot of the live rules, taken before any mutation ------------------
#
# Everything the mutation plan depends on is read from here: which slot is live,
# what that slot contains, which jumps exist, and which tagged rules are stale. One
# snapshot means (a) the plan is a pure function of it, so dry-run and execute agree,
# and (b) the plan cannot be confused by UniFi rewriting rules mid-run.
SNAP_LOADED=0
SNAP_OK=1               # 0 when an IPv4 dump failed: the snapshot is NOT evidence of absence
SNAP6_OK=1              # 0 when the OPTIONAL IPv6 dump failed; suppresses only the v6 guard
SNAP6_WARNED=0          # the v6 warning is once per process, not once per watchdog pass
SNAP_WARNED=0           # ...and so is the IPv4 one; see the note in load_snapshot
SNAP_4_mangle="" SNAP_4_nat="" SNAP_4_filter="" SNAP_6_filter=""
invalidate_snapshot() { SNAP_LOADED=0; }
# IPv6 SUPPORT IS ONE DECISION, MADE ONCE.
#
# It used to be made twice with different tests: sync_all installed the v6 guard when
# `ip6tables` existed, while load_snapshot captured the v6 snapshot only when
# `ip6tables-save` existed. On a gateway with one and not the other, the guard was
# installed but its snapshot was permanently empty — so live_slot saw nothing, every
# pass flushed the live guard chain and added another duplicate FORWARD jump, the
# chain never converged, and the watchdog repeated that every 30 seconds forever.
# In the same state `clear` reported "all vpn-pbr rules removed" while the entire
# IPv6 guard was still installed, because its verification read the same blind
# snapshot. Two tests for one fact is how that happened; now there is one test.
# SNAP6_OK is part of the test on purpose. A gateway can have both ip6tables and
# ip6tables-save present and still have no usable IPv6 netfilter — boot with
# ipv6.disable=1, or without the ip6_table_filter module, and the binaries exist but
# every call fails. "Present" and "usable" are different questions and only the second
# one matters, so an unreadable v6 table is treated as "this gateway has no IPv6
# netfilter", which is exactly what it is.
#
# The two halves are named separately because they answer different questions and
# only one of them is permanent. ip6_tools_present() is a property of the IMAGE — the
# binaries are there or they are not, and no amount of waiting changes it, so it is
# safe to tell the operator about. SNAP6_OK is a property of THIS PASS and can be
# false merely because UniFi was mid-reload, where the right behaviour is silence.
# Folding them into one predicate and testing `command -v ip6tables` separately meant
# an image with ip6tables but NO ip6tables-save satisfied neither branch: no guard was
# installed and nothing was said, under a HEALTHY verdict. That asymmetric image is
# not hypothetical — it is the same one the paragraph above records as a real bug.
ip6_tools_present() {
    command -v ip6tables >/dev/null 2>&1 && command -v ip6tables-save >/dev/null 2>&1
}

have_ip6() {
    ip6_tools_present && [ "$SNAP6_OK" = 1 ]
}

# A FAILED DUMP MUST NOT LOOK LIKE AN EMPTY FIREWALL.
#
# `iptables-save` has no -w option — checked: it rejects one — so it cannot wait for
# /run/xtables.lock, and a UniFi firewall reload makes it fail. The old code sent that
# failure to /dev/null and kept the empty string, and every consumer then concluded
# our rules were absent: live_slot returned "", the rebuild landed in whichever slot
# was actually live, and build_chain's -F emptied a chain the built-in was still
# jumping into. The leak lasted the eight or nine execs it took to refill it, `status`
# said HEALTHY afterwards, and the journal said "applied".
#
# A real dump always declares its chains, so a dump with no `:` line is either an
# error or something we do not understand; either way it is not evidence of absence.
snap_dump() {                        # <save-binary> <table> -> sanitised dump, or non-zero
    local raw
    raw=$("$1" -t "$2" 2>/dev/null) || return 1
    # NO PIPE HERE. This is the single worst defect this project has had, and it is
    # invisible in testing because it depends on SIZE.
    #
    # This line used to be `printf '%s\n' "$raw" | grep -q '^:' || return 1`. `grep -q`
    # exits the instant it matches, and `:INPUT ACCEPT` is the second line of any dump —
    # so on a firewall bigger than the pipe buffer (64 KiB; a UDM SE with UBIOS_WF chains
    # and several VLANs is far past that) printf still has most of its output to write,
    # takes SIGPIPE, and dies with status 141. `set -o pipefail` on line 88 then makes
    # the whole pipeline 141, so this `|| return 1` fires on a PERFECTLY GOOD dump.
    #
    # What that costs: snap_dump fails -> SNAP_OK=0 -> load_snapshot refuses -> cmd_apply
    # returns before installing anything. No marking, no NAT, and NO LEAK GUARD, on every
    # pass, for ever, on precisely the large real-world firewalls this tool is for. The
    # stub dumps are a few hundred bytes, so the suite never came close to the threshold.
    #
    # A pattern match on the variable involves no second process and therefore no pipe.
    # $'\n' IS ANSI-C QUOTING, NOT A SUBPROCESS — and that distinction is the whole bug
    # this line has already had once. The first version wrote the newline as
    # "$(printf '\n')", and command substitution strips ALL trailing newlines from its
    # output, so that expanded to the EMPTY STRING and the pattern degenerated from
    # "a line beginning with ':'" into "contains a colon anywhere".
    #
    # Direction matters: that failed OPEN, not closed. It still rejected empty output and
    # colon-free text, so nothing broke visibly — while quietly accepting exactly the
    # shapes it exists to reject: iptables-save's own timestamped header on its own, a
    # truncated dump, an error message that reached stdout. Acting on a partial view of
    # the firewall is how a live chain gets flushed.
    case "$raw" in
        :*|*$'\n':*) ;;
        *) return 1 ;;
    esac
    # Quotes are stripped so a comment is a single word everywhere it is parsed.
    printf '%s' "$raw" | sed 's/"//g'
}

# IPv4 AND IPv6 HEALTH ARE TRACKED SEPARATELY, AND THAT ASYMMETRY IS THE POINT.
#
# The first version of this integrity check folded the optional IPv6 dump into the
# same SNAP_OK flag as the three mandatory IPv4 ones. The review reproduced what that
# cost: on a gateway where ip6tables exists but its filter table cannot be read, EVERY
# apply refused before installing anything — no IPv4 leak guard, no marking, nothing —
# and the watchdog repeated that refusal every interval forever. A defect affecting
# only IPv6 was escalated into total loss of protection, which is far worse than the
# leak the check was added to prevent, and it is the direct opposite of ipt6()'s own
# rule that an IPv4-only gateway must not be treated as half-applied.
#
# So: the three IPv4 tables are load-bearing and a failure there is fatal to the plan.
# The IPv6 table is optional, and a failure there suppresses only the IPv6 guard for
# that pass — via have_ip6() above — leaving IPv4 protection fully intact.
load_snapshot() {
    [ "$SNAP_LOADED" = 1 ] && return 0
    SNAP_LOADED=1
    SNAP_OK=1 SNAP6_OK=1
    # Read-only, once, before the first mutation and identically in both modes.
    detect_ipt_wait
    SNAP_4_mangle=$(snap_dump iptables-save mangle) || SNAP_OK=0
    SNAP_4_nat=$(snap_dump    iptables-save nat)    || SNAP_OK=0
    SNAP_4_filter=$(snap_dump iptables-save filter) || SNAP_OK=0
    if command -v ip6tables >/dev/null 2>&1 && command -v ip6tables-save >/dev/null 2>&1; then
        if ! SNAP_6_filter=$(snap_dump ip6tables-save filter); then
            SNAP6_OK=0 SNAP_6_filter=""
            if [ "$SNAP6_WARNED" = 0 ]; then
                SNAP6_WARNED=1
                warn "the IPv6 filter table cannot be read, so the IPv6 leak guard is not"
                warn "being managed this pass. IPv4 protection is unaffected. If this gateway"
                warn "has IPv6 disabled that is expected; otherwise check: ip6tables -S"
            fi
        fi
    fi
    if [ "$SNAP_OK" = 1 ]; then
        # Reset, so a RECURRENCE after a recovery is reported again. A flag that
        # latches on for the life of the process would hide the second outage.
        SNAP_WARNED=0
        return 0
    fi
    # ONCE PER PROCESS — the same guard as SNAP6_WARNED and IPT_WAIT_WARNED, and for
    # the same reason, but this branch needed it most and had none. load_snapshot is
    # called TWICE per watchdog pass (once from healthy(), once from cmd_apply), so
    # four unguarded warn() calls here cost eight journal records and eight forks of
    # `logger` every interval — 46,000 records a day, indefinitely, with no back-off
    # (the exponential back-off in cmd_watch throttles only its own one-line summary).
    # The harm is diagnostic, and it is aimed squarely at the person who needs the
    # journal most: `status` signs off by telling the operator to read
    # `journalctl -t vpn-pbr | tail -40`, and in this state those forty lines are ten
    # copies of the same paragraph, with the entire history of what the tool actually
    # did already pushed out of the window.
    if [ "$SNAP_WARNED" = 0 ]; then
        SNAP_WARNED=1
        warn "could not read the current IPv4 firewall (iptables-save failed or returned nothing)."
        warn "Refusing to plan changes from a view of the system we know is incomplete:"
        warn "an unreadable table is not the same thing as an empty one, and acting on"
        warn "that difference is how a live chain gets flushed while traffic is using it."
        warn "(printed once; it will be repeated if the firewall becomes readable and fails again)"
    fi
    return 1
}

snap_of() {                          # <family 4|6> <table>
    load_snapshot
    case "$1/$2" in
        4/mangle) printf '%s\n' "$SNAP_4_mangle" ;;
        4/nat)    printf '%s\n' "$SNAP_4_nat" ;;
        4/filter) printf '%s\n' "$SNAP_4_filter" ;;
        6/filter) printf '%s\n' "$SNAP_6_filter" ;;
    esac
}

# Which slot (A or B) the built-in chains currently jump to for this chain base.
# Empty means none is installed, so a rebuild starts at A.
live_slot() {                        # <family> <table> <chain-base>
    snap_of "$1" "$2" | grep -- "--comment $TAG" |
        grep -oE -- "-j ${3}_[AB]" | head -n1 | sed "s/-j ${3}_//"
}
other_slot() { [ "${1:-}" = A ] && printf B || printf A; }

# The rules currently in a chain, as "arguments after the chain name", one per line —
# the same shape the *_spec functions below produce, so the two can be compared with
# a plain string equality test.
live_content() {                     # <family> <table> <chain>
    snap_of "$1" "$2" | awk -v c="$2" -v ch="$3" '
        $1 == "-A" && $2 == ch { $1=""; $2=""; sub(/^[[:space:]]+/, ""); print }'
}

# Is the jump from a built-in chain to <target> present, with these match args?
#
# NOTE ON MATCH STRINGS: throughout this section a "match string" is a single
# argument such as "-i wgsrv1" or "-i wgsrv1 -o wgclt4", relied upon to word-split
# safely. That is sound here because every value in one is an interface name, which
# cannot contain whitespace. Do not extend these to carry a comment or any
# user-supplied text without switching to arrays.
hook_rule() {                        # <builtin> <target> <match string> -> full spec
    if [ -n "$3" ]; then printf -- '-A %s %s -m comment --comment %s -j %s' "$1" "$3" "$TAG" "$2"
    else                 printf -- '-A %s -m comment --comment %s -j %s' "$1" "$TAG" "$2"; fi
}
# PRESENCE IS NOT ENOUGH — the jump must also still be AHEAD of UniFi's own rules.
#
# This was the review's most valuable finding, because the failure is completely
# silent. Steady state has our jump at FORWARD position 1. The operator then changes
# anything in the UniFi UI, or hits Force Provision, or the WAN flaps; UniFi rebuilds
# its firewall and inserts its own chains at position 1. Our jump is now at position
# 2, BELOW a UniFi chain that ACCEPTs forwarded traffic — so the leak guard is never
# entered again. Nothing has been deleted, so a presence test still passes:
# iptables-save shows the rule, the chain content matches, the plan is empty, and
# `status` prints HEALTHY with reapplies=0 for as long as the gateway stays up. The
# operator's only "is UniFi fighting us?" signal reads clean while the guard is dead.
#
# iptables-save has no position column, but it does emit each chain's rules IN ORDER,
# and the snapshot is already parsed — so "is anything foreign above us?" is answered
# by walking the chain's -A lines until we reach our own. Ordering only matters for
# hooks installed with -I (mode=insert); an appended hook such as mangle OUTPUT is
# meant to run last and has nothing to be displaced from.
hook_present() {                     # <family> <table> <builtin> <target> <match> [mode]
    local want mode=${6:-append} line
    want=$(hook_rule "$3" "$4" "$5")
    # A PURE-BASH MATCH, because the left-hand side is a whole firewall dump — see the
    # long note in snap_dump(). `... | grep -q` takes SIGPIPE on a large dump and, under
    # `set -o pipefail`, reports "absent" for a rule that is present. Wrapping the
    # haystack in newlines and quoting the needle inside the pattern gives an exact
    # WHOLE-LINE match with no subprocess at all, which is both correct and faster.
    local hay
    hay=$'\n'"$(snap_of "$1" "$2")"$'\n'
    [[ $hay == *$'\n'"$want"$'\n'* ]] || return 1
    [ "$mode" = insert ] || return 0
    while IFS= read -r line; do
        [ "$line" = "$want" ] && return 0     # reached ours with nothing foreign above it
        case "$line" in *"--comment $TAG"*) continue ;; esac
        return 1                              # a foreign rule is evaluated before ours
    done <<<"$(snap_of "$1" "$2" | awk -v ch="$3" '$1 == "-A" && $2 == ch')"
    return 1
}

# ---- desired content, expressed as data ----------------------------------------
#
# Each *_spec prints what a chain SHOULD contain: the arguments following the chain
# name, one rule per line. Nothing is executed. Separating "what should be there"
# from "how to get there" is what allows the desired content to be compared against
# the live content, and therefore what allows an already-correct configuration to
# cost zero mutations — which is the property that closed LEAK 2.

# Is FORWARD actually jumping into our leak guard right now?
#
# Deliberately NOT "does the config say KILLSWITCH=1". The question this answers is
# asked by `status` when it must tell the operator whether their traffic is being
# dropped or is escaping to the WAN, and a config file is a statement of intent while
# the FORWARD chain is a statement of fact. They diverge in exactly the situations
# where the answer matters: a config edited but not yet applied, an apply that refused,
# a UniFi reload that wiped the hook a moment ago.
#
# Matches either slot, since which of A/B is live is an implementation detail — see
# the A/B note above sync_chain(). Requires a loaded snapshot.
# PRESENCE IS NOT THE SAME AS BEING IN FORCE, and this function exists to answer the
# second question. `status` uses it to tell an operator abroad whether their traffic is
# being dropped or is escaping to the WAN — the one claim they cannot check for
# themselves — so answering the easier question would be worse than not answering.
#
# The first version grepped the filter snapshot for "-j VPNPBR_FWD_" and stopped there.
# That is exactly the mistake hook_present()'s displacement walk was written to prevent,
# and it is the worst defect this project has had: UniFi reprovisions, rebuilds FORWARD,
# inserts its own chain at position 1, and our jump slides to position 2 — below a chain
# that ACCEPTs forwarded traffic. The jump is still THERE, so a presence grep says yes,
# while not one packet ever reaches it. `status` would then print "the leak guard IS
# installed, so traffic is failing CLOSED" over a live leak.
#
# So walk FORWARD in order and require that nothing foreign is evaluated before us,
# which is what `insert` mode means. Any of our own tagged rules above ours is fine —
# they are ours, and they do not ACCEPT.
guard_installed() {
    local line s need
    # ONE JUMP PER INBOUND SERVER INTERFACE, and every one of them has to be reached.
    #
    # Returning 0 at the FIRST guard jump was the same mistake as the presence grep it
    # replaced, moved one level in. With WGSRV="wgsrv1 tlprt0" there are two jumps, and a
    # foreign rule wedged BETWEEN them leaves the second interface's traffic hitting the
    # foreign rule first — reproduced: an ACCEPT at FORWARD position 2 left wgsrv1
    # completely unguarded while status still printed "failing CLOSED". Every configured
    # server interface must be guarded before we can call the guard in force, so count
    # them and require the whole set above anything foreign.
    # COVERAGE, NOT CARDINALITY. Counting jumps and comparing against the number of
    # WGSRV names assumes the jumps are one-per-name, and nothing enforces that. Two
    # jumps for wgsrv1 and none for tlprt0 counts as two — so an interface with NO guard
    # at all was reported as guarded and `status` printed "failing CLOSED" over it. Two
    # jumps for one name is not exotic: an A/B swap has both slots hooked for a moment,
    # and the preserve path can leave an older one behind.
    #
    # So ask the question that actually matters: has EVERY configured server interface
    # been seen, above anything foreign? `need` holds the outstanding set, and a name is
    # struck off when a guard jump matching that name is reached.
    # Built by word-splitting, not by a space-only text transform: WGSRV is a config
    # value a human types, and a tab or a newline between names is ordinary. `tr -s ' '`
    # left those embedded, so no name ever matched, `need` never emptied, and status
    # reported an unguarded gateway permanently. Everywhere else in this file iterates
    # `for s in $WGSRV`, so this does too — one splitting rule, not two.
    need=""
    for s in $WGSRV; do need="$need $s"; done
    need="$need "
    # CURRENTLY UNREACHABLE, AND KEPT ON PURPOSE — do not "clean this up".
    # cmd_status now intercepts the empty-WGSRV case in its own branch before calling
    # this function, so no caller reaches the refusal below. Measured, not assumed:
    # reverting THIS line alone leaves the suite fully green (mutation 14 survived at
    # 476/476), while reverting it together with cmd_status's branch turns 8 assertions
    # red. The guarantee is real; it is simply held one level up now.
    #
    # It stays because it is the correct answer to this function's OWN question — an
    # empty set is not "covered" — and because the alternative is a landmine: the next
    # caller to ask guard_installed about an unconfigured gateway would get a confident
    # "yes, guarded" for zero interfaces, which is the exact HIGH defect round 12 was
    # written to remove. If you ever make it reachable again, write the test then.
    #
    # Nothing configured => nothing to cover, and "covered" must NOT be the answer:
    # the walk below strikes names off a set, so an EMPTY set is vacuously satisfied
    # and would certify a guard that protects no interface at all. Test for
    # whitespace-only with the same case pattern the walk uses, not against a literal
    # "  " — word-splitting yields ONE trailing space for an empty WGSRV, never two,
    # so the literal comparison was dead code and this refusal never fired.
    case "$need" in *[![:space:]]*) ;; *) return 1 ;; esac
    # Pure-bash substring test rather than a pipe into grep -q — see snap_dump().
    [[ "$(snap_of 4 filter)" == *"-j ${FWD_CHAIN}_"* ]] || return 1
    while IFS= read -r line; do
        case "$line" in
            *"-j ${FWD_CHAIN}_"*)
                for s in $WGSRV; do
                    case "$line" in *" -i $s "*) need=${need/ $s / } ;; esac
                done
                # Whitespace only left => every configured interface is covered.
                case "$need" in *[![:space:]]*) ;; *) return 0 ;; esac ;;
            *"--comment $TAG"*)     continue ;;          # one of ours; keep looking
            *)                      return 1 ;;          # a foreign rule runs before a guard
        esac
    done <<<"$(snap_of 4 filter | awk '$1 == "-A" && $2 == "FORWARD"')"
    return 1
}

# WHICH INTERFACES DOES THE LIVE FIREWALL ACTUALLY GUARD?
#
# guard_installed() answers "is every CONFIGURED interface covered?", which is the right
# question for health but is unanswerable when nothing is configured — and an
# unanswerable question must not be answered anyway. This reads the opposite direction:
# it asks the FORWARD chain what it is guarding, with no reference to the config at all.
#
# It exists because of a false alarm this tool printed on a real gateway. With WGSRV
# blanked, `apply` correctly refused and deliberately left the working rules in force —
# and `status` then announced "traffic ... leaves by the normal WAN, in the clear, from
# your home address" ten lines above its own counters, which showed the hooked guard
# passing 2.65 million packets. A config file states intent; the FORWARD chain states
# fact, and when intent is missing the fact is the only thing left worth printing.
# WALKS IN ORDER, AND CHECKS THE CHAIN ACTUALLY DROPS. Both were missing.
#
# The first version of this function was a presence grep: it collected every
# `-A FORWARD ... -j VPNPBR_FWD_*` line and read its `-i`. That answers "is the jump
# THERE", and the comment above guard_installed() calls the difference between that and
# "is the jump REACHED" the worst defect this project has had. The caller then upgraded
# the answer to "so traffic on those interfaces is still failing CLOSED" — a
# certification, from evidence that cannot support one. Two ways it was wrong, both
# reproduced:
#
#   DISPLACED — UniFi reprovisions, inserts its own rule at FORWARD position 1, and our
#   jump slides to position 2 below something that ACCEPTs. Not one packet reaches the
#   guard, and the grep still finds the line.
#
#   FLUSHED — the jump is in place but VPNPBR_FWD_A is empty (one refused iptables
#   command mid-sync leaves flush-done, refill-not-done). The packet enters the chain and
#   falls straight through it.
#
# So this now stops at the first foreign rule, exactly as guard_installed() does, and
# additionally requires the target chain to contain a DROP. It returns the interfaces
# whose traffic is genuinely being dropped — nothing more.
#
# A jump with NO `-i` match is a catch-all: it guards every interface, so it is reported
# as `(all-interfaces)` rather than skipped. Skipping it made an interface-less guard —
# which an older release could install with an empty WGSRV — read as "no guard is
# installed ... in the clear", the same false alarm in a different disguise.
guarded_ifaces() {                   # -> interfaces whose traffic is ACTUALLY dropped
    local snap line found=""
    snap=$(snap_of 4 filter) || return 0        # unreadable: claim nothing
    while IFS= read -r line; do
        case "$line" in
            *"-j ${FWD_CHAIN}_"*)
                # Which slot does this jump target, and does that chain actually drop?
                local tgt
                tgt=${line##*-j }
                tgt=${tgt%% *}
                # SCOPED TO THAT CHAIN. `case $snap in *"-A $tgt "*"-j DROP"*)`
                # matched a DROP ANYWHERE later in the dump — UniFi's own, or the
                # IPv6 guard's — so a toothless chain passed whenever any other
                # chain dropped anything.
                case $(printf '%s\n' "$snap" |
                       awk -v c="$tgt" '$1 == "-A" && $2 == c && /-j DROP/ { f = 1 }
                                        END { print f + 0 }') in
                    1) ;;
                    *) continue ;;                       # hooked but toothless
                esac
                case "$line" in
                    *" -i "*)
                        # Parameter expansion, not a word loop with a carried `prev`:
                        # the loop version leaked `prev` between iterations, so the
                        # second jump in a two-server config read the first one's field.
                        local rest
                        rest=${line#*-i }
                        found="$found ${rest%% *}" ;;
                    *)  found="$found (all-interfaces)" ;;
                esac ;;
            *"--comment $TAG"*) continue ;;              # one of ours; keep walking
            *)  break ;;                                 # a foreign rule runs first: stop
        esac
    done <<<"$(printf '%s\n' "$snap" | awk '$1 == "-A" && $2 == "FORWARD"')"
    # PRINT NOTHING WHEN NOTHING IS GUARDED, with an explicit test rather than
    # trusting the pipeline to yield an empty string. `printf '%s\\n'` with NO
    # arguments prints one newline, which `tr` turns into a single SPACE — so the
    # unguarded case returned " ", every caller's `[ -n "$(guarded_ifaces)" ]` was
    # true, and status certified a leak guard on a gateway with NO rules installed
    # at all. Same empty-list-renders-as-whitespace defect as round 12's `"  "`
    # comparison, made again inside the fix for it. Test the accumulator, not its
    # rendering.
    [ -z "${found// /}" ] && return 0
    printf '%s' "$(printf '%s\n' $found | sort -u | tr '\n' ' ')"
}

# THE ONE PLACE THAT ANSWERS "leak, or drop?"
#
# Round 14 taught this branch by branch and the lesson kept not generalising: the MISMATCH
# arm learned to consult the guard while its neighbours — the "nothing is marking" arms —
# went on asserting "in the clear" from no evidence at all, and a third arm decided it
# from $KILLSWITCH, which is the config's INTENT and not the firewall's state. A config
# saying KILLSWITCH=1 over a wiped firewall is the exact case the guard exists for.
#
# So there is now one predicate, and every verdict calls it. Unmarked traffic bound for
# the internet is dropped if and only if a guard chain is REACHED and holds a DROP, which
# is precisely what guarded_ifaces() reports. Returns 0 = the traffic is being dropped.
traffic_fails_closed() {
    [ -n "$(guarded_ifaces)" ] && [ "${SNAP_UNREADABLE:-0}" != 1 ]
}

guard_spec() {                       # IPv4 leak guard
    [ "$KILLSWITCH" = 1 ] || return 0
    printf -- '-o %s -j RETURN\n' "$VPN_IFACE"
    local n
    for n in $BYPASS_NETS; do printf -- '-d %s -j RETURN\n' "$n"; done
    printf -- '%s\n' '-m limit --limit 6/min -j LOG --log-prefix vpn-pbr-leak-drop: --log-level 4'
    printf -- '%s\n' '-j DROP'
}

# IPv6 has its own routing tables and its own default route, so internet-bound IPv6
# would bypass the IPv4 marking entirely. A blanket DROP is the WRONG fix — it also
# blocks IPv6 to your own LAN, and unlike the IPv4 guard it does so always rather
# than only while the tunnel is down. So this mirrors the IPv4 guard: exempt the VPN
# interface and everything local, drop only what would escape. "Local" includes
# prefixes discovered from the routing table, because an ISP-delegated prefix cannot
# be hard-coded and rotates.
guard6_spec() {
    [ "$KILLSWITCH" = 1 ] || return 0
    [ "$BLOCK_IPV6" = 1 ] || return 0
    printf -- '-o %s -j RETURN\n' "$VPN_IFACE"
    local n
    for n in $BYPASS_NETS6 $(discover_local_nets6); do printf -- '-d %s -j RETURN\n' "$n"; done
    printf -- '%s\n' '-m limit --limit 6/min -j LOG --log-prefix vpn-pbr-leak-drop6: --log-level 4'
    printf -- '%s\n' '-j DROP'
}

pre_spec() {                         # mangle PREROUTING: exemptions, mark, save
    local n
    # Exemptions first — the ordering this private chain exists to guarantee.
    for n in $BYPASS_NETS; do printf -- '-d %s -j RETURN\n' "$n"; done
    printf -- '-j MARK --set-xmark %s/%s\n' "$MARK" "$MASK"
    printf -- '-j CONNMARK --save-mark --nfmask %s --ctmask %s\n' "$MASK" "$MASK"
}

# Restore the connection's mark onto packets the gateway itself emits, so a locally
# originated reply follows the same tunnel. Masked: an unmasked restore would
# overwrite the whole mark word on EVERY locally generated packet, including UniFi's
# own bits (its blackhole selector lives at bit 16, outside the 0x7e0000 field).
# RESTRICTED TO CONNECTIONS WE ACTUALLY MARKED.
#
# The masking above stops the restore from overwriting the whole 32-bit word, but it
# does not stop it writing ZERO into UniFi's policy field on every locally generated
# packet whose connection carries no saved mark of ours — which is most of them. A
# packet UniFi had marked for its own routing would have that decision erased on the
# way out. Matching the connmark first means we only ever restore onto connections
# this tool stamped, so the collateral write disappears entirely while the intended
# behaviour (a reply on a wgsrv1-originated connection follows the same tunnel) is
# unchanged. `-m connmark [!] --mark value[/mask]` is a standard match.
out_spec() {
    printf -- '-m connmark ! --mark 0x0/%s -j CONNMARK --restore-mark --nfmask %s --ctmask %s\n' \
        "$MASK" "$MASK" "$MASK"
}

mss_spec() { printf -- '%s\n' '-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu'; }

# iptables-save does not echo back exactly what you fed in: it quotes comments and
# log prefixes, and appends a space inside --log-prefix. Quotes are stripped when the
# snapshot is taken; this squeezes the remaining whitespace so both sides of the
# comparison are in one canonical form. Without it every chain would look changed on
# every run and the zero-mutation property would silently never engage.
norm() { sed -e 's/[[:space:]][[:space:]]*/ /g' -e 's/^ //' -e 's/ *$//'; }

# =============================================================================
# HOW WE DECIDE A CHAIN IS ALREADY CORRECT — and why not by comparing the text
# =============================================================================
# The obvious test is "does the live chain read exactly like the desired chain?".
# It is also wrong, and it failed in production-shaped ways twice in one review.
#
# The problem: we build the desired text ourselves, but the live text comes back
# from `iptables-save`, and save is NOT a faithful echo. Each netfilter extension
# has its own C save routine that re-renders the rule canonically:
#   * libxt_LOG omits `--log-level` entirely when the level is the default (4). We
#     wrote `--log-level 4`, so the two strings could never be equal — the guard was
#     torn down and rebuilt roughly 2,880 times a day, `status` said NOT HEALTHY on a
#     perfectly working gateway, and the DROP counters that prove the guard is
#     earning its keep were zeroed every 30 seconds.
#   * the implicit tcp match is always printed back with an explicit `-m tcp`. We
#     wrote `-p tcp --tcp-flags ...`, so MSS_CLAMP=1 produced the identical loop in
#     a different chain.
# Two extensions, two defects, same root cause: we were guessing at the output of
# code we do not control, once per construct, forever.
#
# So we stop guessing. Each chain carries a MARKER as its first rule — a comment
# with no target, which matches nothing and falls through, and whose only content is
# a digest of the desired rules. A comment is the one construct iptables-save
# round-trips verbatim, so the marker means what we wrote no matter which extensions
# appear below it. Convergence is then:
#
#     the live marker digest equals the desired digest   (content is what we wanted)
#     AND the live rule count equals the desired count   (nothing was removed)
#
# WHAT THIS DELIBERATELY GIVES UP: if something edits a rule INSIDE our chain while
# keeping the rule count the same, the marker still matches and we will not notice.
# A full text comparison would have caught that — at the price of never converging at
# all, which is the defect we actually had. The count check covers the realistic
# case, which is a chain being flushed or partly deleted.
spec_digest() {
    if   command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -c1-12
    elif command -v md5sum    >/dev/null 2>&1; then md5sum    | cut -c1-12
    else cksum | tr -cd '0-9' | cut -c1-12
    fi
}
marker_rule() { printf -- '-m comment --comment %s:g=%s' "$TAG" "$1"; }
converged() {                        # <live content> <desired content>
    local lm dm lc dc
    lm=$(printf '%s\n' "$1" | sed -n '1p')
    dm=$(printf '%s\n' "$2" | sed -n '1p')
    [ -n "$dm" ] || return 1
    [ "$lm" = "$dm" ] || return 1
    lc=$(printf '%s\n' "$1" | grep -c '[^[:space:]]')
    dc=$(printf '%s\n' "$2" | grep -c '[^[:space:]]')
    [ "$lc" = "$dc" ]
}

# Our tagged rules that live in a BUILT-IN chain — i.e. the jumps, and the NAT rule.
#
# The restriction to built-ins is load-bearing, not tidiness. The marker rule above
# carries `--comment vpnpbr:g=<digest>`, which contains `--comment vpnpbr` as a
# substring, so the old "grep every tagged rule in the table" would now match the
# markers sitting inside our own chains. retire_stale would then delete each marker
# (they are not jumps, so they are not in desired_hooks), the next pass would see a
# chain whose marker is missing, rebuild it, and delete the marker again — a
# permanent rebuild loop, which is precisely the class of bug the marker was
# introduced to end. Saying what we mean — "the jumps we installed into UniFi's
# chains" — removes the trap instead of tiptoeing around it.
BUILTINS_RE='^(PREROUTING|INPUT|FORWARD|OUTPUT|POSTROUTING)$'
tagged_builtin_rules() {             # <family> <table>
    snap_of "$1" "$2" | awk -v tag="--comment $TAG" -v re="$BUILTINS_RE" '
        $1 == "-A" && $2 ~ re && index($0, tag) { print }'
}

# ---- the monotonic sync --------------------------------------------------------

# Build a whole chain in a slot that nothing references yet.
# The -F is safe here precisely BECAUSE the slot is unreferenced: it exists to clear
# residue from a previous run that died mid-way, and can never expose live traffic.
# Returns non-zero if ANY rule failed to append. The -N and -F failures are still
# ignored, and deliberately: -N fails when the chain already exists (expected, that
# is the residue case this handles) and -F fails when it does not (harmless). An -A
# failing is different in kind — it means the chain we are about to hook traffic into
# is incomplete, and hooking a half-built guard chain is a leak.
build_chain() {                      # <family> <table> <chain>; content on stdin
    local fam=$1 tbl=$2 ch=$3 line rc=0
    if [ "$fam" = 6 ]; then
        ipt6 -t "$tbl" -N "$ch" 2>/dev/null
        ipt6 -t "$tbl" -F "$ch" 2>/dev/null
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            # shellcheck disable=SC2086
            ipt6 -t "$tbl" -A "$ch" $line || rc=1
        done
    else
        ipt -t "$tbl" -N "$ch" 2>/dev/null
        ipt -t "$tbl" -F "$ch" 2>/dev/null
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            # shellcheck disable=SC2086
            ipt -t "$tbl" -A "$ch" $line || rc=1
        done
    fi
    return $rc
}

emit_hook() {                        # <family> <table> <builtin> <insert|append> <target> <match>
    local fam=$1 tbl=$2 builtin=$3 mode=$4 target=$5 match=$6
    local pos=(); [ "$mode" = insert ] && pos=(1)
    local flag=-A; [ "$mode" = insert ] && flag=-I
    if [ "$fam" = 6 ]; then
        # shellcheck disable=SC2086
        ipt6 -t "$tbl" "$flag" "$builtin" ${pos[@]+"${pos[@]}"} $match \
            -m comment --comment "$TAG" -j "$target"
    else
        # shellcheck disable=SC2086
        ipt -t "$tbl" "$flag" "$builtin" ${pos[@]+"${pos[@]}"} $match \
            -m comment --comment "$TAG" -j "$target"
    fi
}

unhook() {                           # <family> <table> <builtin> <target> <match>
    local fam=$1 tbl=$2 builtin=$3 target=$4 match=$5
    if [ "$fam" = 6 ]; then
        # shellcheck disable=SC2086
        ipt6 -t "$tbl" -D "$builtin" $match -m comment --comment "$TAG" -j "$target" 2>/dev/null
    else
        # shellcheck disable=SC2086
        ipt -t "$tbl" -D "$builtin" $match -m comment --comment "$TAG" -j "$target" 2>/dev/null
    fi
}

# Bring one chain and its jumps to the desired state, emitting NOTHING if they are
# already right. The ordering is the invariant described at the top of this file:
# build the new slot, hook it, only then unhook and destroy the old one.
#
# INPUTS ARE VARIABLES, NOT A PIPE, AND THAT IS DELIBERATE. An earlier version was
# invoked as `guard_spec | sync_chain ...`. Every element of a bash pipeline runs in
# its own subshell, so the $SYNC_TARGET this function sets was discarded the instant
# the pipeline ended. retire_stale then saw no desired hooks, concluded the live ones
# were stale, and DELETED THE GUARD without installing a replacement — a worse
# failure than the bug being fixed, and invisible except by counting the mutations of
# a second consecutive apply. Same trap as the discovery caches. Keep the plumbing
# subshell-free: $DESIRED in, $SYNC_TARGET out, no pipes.
#
#   $DESIRED      — the wanted chain content, one rule per line
#   $HOOK_MATCHES — newline-separated match strings, one jump each
#                   (a single empty line means one jump with no match args)
#   $SYNC_TARGET  — set on return to the chain that is live afterwards
sync_chain() {                       # <family> <table> <chain-base> <builtin> <insert|append>
    local fam=$1 tbl=$2 base=$3 builtin=$4 mode=$5
    local desired live slot target newslot newtarget m ok rc=0 digest
    desired=$(printf '%s\n' "$DESIRED" | norm)
    digest=$(printf '%s' "$desired" | spec_digest)
    desired=$(printf '%s\n%s' "$(marker_rule "$digest")" "$desired")

    slot=$(live_slot "$fam" "$tbl" "$base")
    target="${slot:+${base}_${slot}}"     # the chain that is live RIGHT NOW, if any
    # --force skips only the "is it already right?" decision. It must NOT pretend the
    # gateway is empty: the previous version did that by blanking the snapshot, so
    # live_slot returned nothing, the rebuild landed in slot A — the slot that was
    # LIVE — and build_chain flushed a chain the FORWARD jump still pointed at. That
    # is LEAK 2, reintroduced by the one flag an operator reaches for when they
    # already suspect something is wrong. It also duplicated every jump, permanently,
    # once per invocation, while still reporting HEALTHY.
    if [ -n "$target" ] && [ "$FORCE" != 1 ]; then
        live=$(live_content "$fam" "$tbl" "$target" | norm)
        if converged "$live" "$desired"; then
            ok=1
            while IFS= read -r m; do
                hook_present "$fam" "$tbl" "$builtin" "$target" "$m" "$mode" || { ok=0; break; }
            done <<<"$HOOK_MATCHES"
            if [ "$ok" = 1 ]; then SYNC_TARGET=$target; return 0; fi
        fi
    fi

    newslot=$(other_slot "${slot:-B}")
    newtarget="${base}_${newslot}"

    # THE SLOT WE ARE ABOUT TO FLUSH MUST NOT BE REFERENCED BY ANYTHING.
    #
    # build_chain begins with -F, and that is only safe because the slot is unused.
    # live_slot() answers "which slot is live?" with `head -n1`, so if TWO tagged
    # jumps exist — which a partially-failed previous pass can leave behind, since
    # the emit_hook loop can succeed for wgsrv1 and fail for tlprt0 — it sees only
    # the first, and the "unused" slot we pick may still have traffic flowing into
    # it. Removing our own jumps to the target first restores the invariant. These
    # deletes are unconditional and their failure is ignored, exactly like the
    # create-then-flush idiom above: in the ordinary case the rule is not there and
    # the -D is a harmless no-op, so the emitted sequence still never branches on a
    # probe and dry-run and execute stay identical.
    while IFS= read -r m; do
        # BEFORE removing this match's jump to the slot we are about to flush, make
        # sure the match still has a jump to the COMPLETE live chain. With more than
        # one inbound server (WGSRV="wgsrv1 tlprt0"), a partially-failed previous pass
        # can leave wgsrv1 pointing at the new slot and tlprt0 pointing only at the
        # old one. Unhooking blindly then deleted tlprt0's ONLY guard jump and left it
        # with no rule in FORWARD at all for the twelve execs it took to rebuild —
        # violating this file's own "at no instant is there a gap" invariant, in the
        # very code added to protect it. Both chains are complete, so adding the jump
        # first is always safe. (hook_present reads the pre-mutation snapshot, so this
        # branch does not make the emitted sequence depend on a live probe.)
        if [ -n "$target" ] && ! hook_present "$fam" "$tbl" "$builtin" "$target" "$m"; then
            emit_hook "$fam" "$tbl" "$builtin" "$mode" "$target" "$m"
        fi
        unhook "$fam" "$tbl" "$builtin" "$newtarget" "$m"
    done <<<"$HOOK_MATCHES"

    # A CHAIN WE COULD NOT FINISH BUILDING MUST NEVER BE HOOKED.
    #
    # This is the bug the round-2 leak lens reproduced, and it directly contradicted
    # build_chain's own docstring three functions up ("hooking a half-built guard
    # chain is a leak"). The old code folded build_chain's status into rc and then
    # hooked anyway. One refused `-A VPNPBR_FWD_B -j DROP` therefore put a guard
    # chain with no DROP at FORWARD position 1, ahead of the complete old chain —
    # and although that first pass was still safe (the packet fell through to the old
    # chain), the NEXT pass saw slot B as live, chose A as "unused", and flushed A
    # while FORWARD position 2 was still jumping into it. Nine execs later the
    # traveller's traffic had left via the home WAN, and the run logged "applied".
    if ! build_chain "$fam" "$tbl" "$newtarget" <<<"$desired"; then
        SYNC_FAILED=1
        # Destroy the half-built slot rather than leaving a plausible-looking chain
        # for the next pass to adopt. It is unreferenced — we have not hooked it, and
        # the unhook loop above removed any stale jump — so this is safe.
        if [ "$fam" = 6 ]; then
            ipt6 -t "$tbl" -F "$newtarget" 2>/dev/null; ipt6 -t "$tbl" -X "$newtarget" 2>/dev/null
        else
            ipt  -t "$tbl" -F "$newtarget" 2>/dev/null; ipt  -t "$tbl" -X "$newtarget" 2>/dev/null
        fi
        SYNC_TARGET=$target          # keep whatever was live; may be empty
        warn "netfilter refused a rule while building $newtarget (xtables lock?)."
        warn "It was NOT hooked, and the half-built chain has been removed."
        warn "${target:+$target stays in force. }The next pass will retry."
        return 1
    fi

    # New jumps in BEFORE old jumps out. Both chains are complete, so a packet
    # arriving between the two commands is handled correctly either way.
    while IFS= read -r m; do
        emit_hook "$fam" "$tbl" "$builtin" "$mode" "$newtarget" "$m" || rc=1
    done <<<"$HOOK_MATCHES"

    SYNC_TARGET=$newtarget
    if [ "$rc" != 0 ]; then
        SYNC_FAILED=1
        warn "netfilter refused a jump into $newtarget (xtables lock?)."
        warn "The chain itself is complete, so traffic reaching it is handled correctly."
        warn "The previous rules are being LEFT IN PLACE rather than retired, so the"
        warn "gateway keeps working protection instead of a half-installed one."
    fi
    return $rc
}

# The jumps this configuration wants, one full rule spec per line. retire_stale
# deletes every tagged rule in the snapshot that is not in here, which is what
# removes the previous slot's jumps and any rule left by an older configuration.
desired_hooks() {
    [ -n "${LIVE_FWD:-}" ]  && for s in $WGSRV; do hook_rule FORWARD "$LIVE_FWD" "-i $s"; echo; done
    [ -n "${LIVE_PRE:-}" ]  && for s in $WGSRV; do hook_rule PREROUTING "$LIVE_PRE" "-i $s"; echo; done
    [ -n "${LIVE_OUT:-}" ]  && { hook_rule OUTPUT "$LIVE_OUT" ""; echo; }
    [ -n "${LIVE_MSS:-}" ]  && for s in $WGSRV; do hook_rule FORWARD "$LIVE_MSS" "-i $s -o $VPN_IFACE"; echo; done
    [ -n "${LIVE_NAT:-}" ]  && { printf -- '%s\n' "$LIVE_NAT"; }
    return 0
}
desired_hooks6() {
    [ -n "${LIVE_FWD6:-}" ] && for s in $WGSRV; do hook_rule FORWARD "$LIVE_FWD6" "-i $s"; echo; done
    return 0
}

# Delete tagged rules that are no longer wanted, then destroy chains nothing points
# at. Runs LAST, so everything it removes has already been superseded.
retire_stale() {
    local want want6 line chain tbl
    want=$(desired_hooks | norm)
    want6=$(desired_hooks6 | norm)

    for tbl in mangle nat filter; do
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            [[ $'\n'"$want"$'\n' == *$'\n'"$(printf '%s' "$line" | norm)"$'\n'* ]] && continue
            # shellcheck disable=SC2086
            set -- $line
            chain=$2; shift 2
            ipt -t "$tbl" -D "$chain" "$@" 2>/dev/null
        done <<<"$(tagged_builtin_rules 4 "$tbl")"
    done
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [[ $'\n'"$want6"$'\n' == *$'\n'"$(printf '%s' "$line" | norm)"$'\n'* ]] && continue
        # shellcheck disable=SC2086
        set -- $line
        chain=$2; shift 2
        ipt6 -t filter -D "$chain" "$@" 2>/dev/null
    done <<<"$(tagged_builtin_rules 6 filter)"

    retire_chains
}

# Destroy every slot chain of ours that is not currently the live target.
retire_chains() {
    local spec fam tbl base live ch slot
    for spec in "4 mangle $PRE_CHAIN ${LIVE_PRE:-}" \
                "4 mangle $OUT_CHAIN ${LIVE_OUT:-}" \
                "4 mangle $MSS_CHAIN ${LIVE_MSS:-}" \
                "4 filter $FWD_CHAIN ${LIVE_FWD:-}" \
                "6 filter $FWD6_CHAIN ${LIVE_FWD6:-}"; do
        # shellcheck disable=SC2086
        set -- $spec
        fam=$1 tbl=$2 base=$3; live=${4:-}
        for slot in A B; do
            ch="${base}_${slot}"
            [ "$ch" = "$live" ] && continue
            # Pure-bash, whole-line-anchored; see snap_dump() for why this is not a pipe.
        [[ $'\n'"$(snap_of "$fam" "$tbl")" == *$'\n'":$ch "* ]] || continue
            if [ "$fam" = 6 ]; then
                ipt6 -t "$tbl" -F "$ch" 2>/dev/null; ipt6 -t "$tbl" -X "$ch" 2>/dev/null
            else
                ipt -t "$tbl" -F "$ch" 2>/dev/null;  ipt -t "$tbl" -X "$ch" 2>/dev/null
            fi
        done
    done
}

# ---- the whole desired state, in one place -------------------------------------
#
# Executing this IS `apply`. Capturing it with DRYRUN=1 and checking it is empty IS
# the health check — which is why health now automatically covers every setting,
# including the IPv6 guard and every config knob, rather than the hand-picked
# handful an earlier version probed for.
# When we cannot resolve a mark this pass, the marking rules are not ours to rebuild
# — but they must also not be thrown away. Adopting whatever is currently live as
# "desired" keeps retire_stale's hands off it.
#
# WHY PRESERVING IS THE SAFE CHOICE: resolution can fail transiently, e.g. while
# UniFi is reprovisioning, on a gateway whose tunnel is perfectly healthy. Tearing
# down working marking on a transient failure would black-hole the traveller's
# traffic against our own guard until the next poll. If instead the tunnel really is
# down, the stale marking is harmless: UniFi replaces that table's default with a
# blackhole route, so marked packets are discarded rather than leaked, and anything
# that does escape the table still meets the guard.
# THE ONE CONFIGURATION ERROR IN THIS FAMILY THAT USED TO FAIL *OPEN*.
#
# Every other way of misconfiguring the outbound tunnel fails closed: a WGSRV typo is
# refused, a VPN_IFACE that does not exist lands in the degraded branch and the guard
# drops. But naming a REAL interface that is not a tunnel — most obviously the WAN,
# eth8 — worked perfectly, and that is the disaster. UniFi has a routing policy for
# the WAN table, so resolve_mark succeeds; the "leak guard" is then built with
# `-o eth8 -j RETURN` as its first rule, i.e. it exempts the leak; the marking stamps
# every packet from wgsrv1 into the WAN table; and the MASQUERADE rule source-NATs the
# traveller onto the home public address. One hundred per cent of their traffic — TLS
# SNI, DNS, everything — leaves from home, and `status` certifies it as HEALTHY.
#
# `use eth8` is a plausible typo, and `list` prints the WAN in the same row format as
# the tunnels, complete with a table and an fwmark. Worse, the config file is editable
# by hand (README and config.example both say to edit it), which bypasses `use`
# entirely and reaches the same state on the unattended boot path with no human
# present at all. So the check lives in cmd_apply, where every path must pass through
# it, and cmd_use repeats it early only so the operator gets the refusal before their
# config is rewritten.
#
# Refusing means no rules at all, which leaves the traveller's traffic on the WAN
# unprotected — the same place refusing to run the tool entirely would leave it. That
# is worse than a working tunnel and far better than the alternative, which is
# ACTIVELY building the leak and reporting it healthy. The refusal is loud, `status`
# says NOT HEALTHY, and the remedy is one command.
vpn_iface_sane() {                   # <iface>; 0 = safe to route through
    printf '%s' "$1" | grep -qE "$CANDIDATE_RE" && return 0
    [ "${ALLOW_NON_VPN_IFACE:-0}" = 1 ] && return 0
    return 1
}
explain_non_vpn_iface() {            # <iface>
    warn "$1 does not look like a VPN client interface (it matches none of"
    warn "CANDIDATE_RE=$CANDIDATE_RE)."
    warn "Routing the tunnel out a non-VPN interface — your WAN, above all — is the"
    warn "exact leak this tool exists to prevent: every packet would leave from your"
    warn "home address, and the guard would exempt it rather than stop it."
    warn "Run 'vpn-pbr list' and pick a row from the FIRST table. If $1 really is a"
    warn "VPN client whose name this tool does not recognise, set ALLOW_NON_VPN_IFACE=1"
    warn "in $CONF to say so deliberately — it is read at every boot, which --force"
    warn "could not be."
}

# Is the chosen tunnel genuinely unusable, or did we merely fail to READ its policy?
#
# WHY THE DIFFERENCE MATTERS ENOUGH TO NEED ITS OWN FUNCTION.
#
# resolve_mark returning nothing has two completely different causes that look
# identical from inside resolve_mark:
#
#   1. The tunnel is really down. UniFi withdraws its `ip rule`, and the tunnel's
#      routing table is left holding `blackhole default`. Steering traffic into it
#      would silently discard every packet.
#   2. The tunnel is fine, but `ip rule show` did not contain the rule at the instant
#      we read it — because UniFi was mid-reprovision. That is not a rare corner: a
#      UniFi reprovision is the exact event that wipes our chains, and therefore the
#      entire reason the watchdog exists. It is the most likely moment for a poll to
#      land on a half-built rule set.
#
# The review reproduced what happens when the two are conflated. With KILLSWITCH=0 and
# a working tunnel, one transient blind read tore out the marking, the connmark
# restore and the MASQUERADE — and since KILLSWITCH=0 installs no guard either, every
# packet from the traveller fell through to UniFi's catch-all `from all lookup
# 201.eth8` and left by the home WAN in the clear until the next poll repaired it. Up
# to WATCH_INTERVAL of unprotected traffic, caused by a read that raced a reload, in
# the configuration the recovery ladder tells a cut-off traveller to adopt.
#
# The information needed to tell the two apart was already on hand, just never asked
# for: whether the interface exists, whether it is up, and whether any routing table
# holds a real default route out of it. discover_tables_for_iface answers the third
# for free — it matches on the literal first field `default`, so a `blackhole default`
# line does not match it and a blackholed table reports as no table at all.
#
# So: unusable means MISSING, or DOWN, or no routable table. Anything else is a read
# that lost a race, and the correct response to losing a race is to change nothing.
tunnel_unusable() {                  # <iface>; 0 = genuinely unusable, 1 = just unread
    iface_exists "$1" || return 0
    iface_up "$1"     || return 0
    [ -z "$(discover_tables_for_iface "$1")" ] && return 0
    return 1
}

preserve_live_marking() {
    local sl
    sl=$(live_slot 4 mangle "$PRE_CHAIN"); [ -n "$sl" ] && LIVE_PRE="${PRE_CHAIN}_$sl"
    sl=$(live_slot 4 mangle "$OUT_CHAIN"); [ -n "$sl" ] && LIVE_OUT="${OUT_CHAIN}_$sl"
    sl=$(live_slot 4 mangle "$MSS_CHAIN"); [ -n "$sl" ] && LIVE_MSS="${MSS_CHAIN}_$sl"
    LIVE_NAT=$(snap_of 4 nat | grep -- "--comment $TAG")
    return 0
}

sync_all() {
    LIVE_FWD="" LIVE_FWD6="" LIVE_PRE="" LIVE_OUT="" LIVE_MSS="" LIVE_NAT=""
    SYNC_FAILED=0
    local s

    explain "HOW TO READ THIS PLAN. Each block below builds one chain of our own and"
    explain "then points a built-in chain at it. Within a block the five structural"
    explain "lines are always the same and do no filtering at all:"
    explain "    -D <builtin> ... -j VPNPBR_x   unhook a previous copy, if any"
    explain "    -N VPNPBR_x                    create the chain"
    explain "    -F VPNPBR_x                    empty it"
    explain "    -A VPNPBR_x ... --comment vpnpbr:g=<hex>   fingerprint (matches nothing)"
    explain "    -I/-A <builtin> ... -j VPNPBR_x            hook it up"
    explain "They exist so this can be re-run safely: your original commands appended"
    explain "rules, so running them twice gave you two copies of everything. Creating"
    explain "and flushing unconditionally (rather than checking first) is also what"
    explain "makes this preview exactly what executes — there is nothing to guess."
    explain "The fingerprint is a hash of the chain's intended contents; it is how the"
    explain "watchdog answers 'is this already right?' in one grep, without comparing"
    explain "rule text against iptables-save, which re-renders rules and made an"
    explain "earlier version rebuild the firewall every 30 seconds forever."

    # The guard goes in FIRST and comes out LAST, so it brackets everything else.
    if [ "$KILLSWITCH" = 1 ] && [ -n "$VPN_IFACE" ]; then
        explain "=== IPv4 LEAK GUARD (kill switch; KILLSWITCH=0 removes this whole block)"
        explain "Not in your original commands. In FORWARD, so it only sees traffic being"
        explain "routed THROUGH the gateway — never SSH, the UI, DNS or the WireGuard"
        explain "handshake, which are all INPUT. It lets through anything already leaving"
        explain "by $VPN_IFACE and anything bound for your LAN, logs the rest at 6/min,"
        explain "then drops it. Without it, a NordVPN outage means you silently browse"
        explain "from your home address until you happen to notice."
        HOOK_MATCHES=$(for s in $WGSRV; do printf -- '-i %s\n' "$s"; done)
        DESIRED=$(guard_spec); sync_chain 4 filter "$FWD_CHAIN" FORWARD insert
        LIVE_FWD=$SYNC_TARGET
        if [ "$BLOCK_IPV6" = 1 ] && have_ip6; then
            explain "=== IPv6 LEAK GUARD (BLOCK_IPV6=0 removes this whole block)"
            explain "Not in your original commands, and it covers a hole they could not:"
            explain "every marking rule here is iptables, which is IPv4 ONLY. If your"
            explain "tunnel ever hands out IPv6, that traffic bypasses the marking"
            explain "entirely and leaves by your home connection. Same shape as above,"
            explain "with your LAN's IPv6 prefixes discovered from the routing table"
            explain "because your ISP delegates them and they change."
            DESIRED=$(guard6_spec); sync_chain 6 filter "$FWD6_CHAIN" FORWARD insert
            LIVE_FWD6=$SYNC_TARGET
        fi
    fi

    if [ -z "$MARK" ]; then
        # No usable routing policy for the chosen tunnel — it is down, or UniFi has
        # not published one yet.
        #
        # WITH THE KILL SWITCH ON, keep whatever marking is already installed. Ripping
        # it out and putting it back on the next poll would churn the mangle table
        # every interval while the tunnel is down, and the guard is dropping the
        # traffic anyway, so the marking is harmless.
        #
        # WITH THE KILL SWITCH OFF, retire it — which is what leaving LIVE_* empty
        # makes retire_stale do. This is the fix for a defect the review reproduced:
        # KILLSWITCH=0 is the documented way to recover when you are cut off, and in
        # the single most likely reason to BE cut off (the tunnel dropped), it
        # recovered nothing. The guard came out, but the marking stayed, so every
        # packet was still stamped into a routing table whose only entry UniFi had
        # replaced with `blackhole default` — the kernel silently discarded it. The
        # operator had removed the kill switch, still had no internet, and nothing
        # told them why. "Stop dropping my traffic" can only mean "stop steering it
        # into a hole" as well; steering and dropping are two halves of one decision.
        #
        # ...but only when the tunnel is REALLY unusable. See tunnel_unusable(). If the
        # interface is up and still has a routable table, this pass simply failed to
        # read the rule, and tearing down working steering over a lost race would open
        # a WAN leak for up to WATCH_INTERVAL. Changing nothing is always safe here:
        # the marking that is already installed was correct a moment ago, and if the
        # tunnel really is going away the next poll will see it missing or down.
        #
        # AND ONLY FOR A BOUNDED NUMBER OF PASSES. "Transient" is a claim about time, so
        # it has to expire. tunnel_unusable() asks whether the interface is up and has a
        # route; it never asks whether the fwmark rule can be READ, and those come apart
        # permanently in at least two ways this file already documents: UniFi publishing
        # a rule shape the allowlist refuses (a destination-scoped Traffic Route), or the
        # tunnel's policy being withdrawn while its route lingers. In that state the old
        # code preserved the existing marking for ever.
        #
        # With UNIFI_FAILCLOSED_BIT=1 that is not merely stale, it is a trap: the
        # preserved rules carry bit 16, so every packet is blackholed by UniFi's rule
        # 32765 — and because the preserve branch never rebuilds the marking, neither
        # setting KILLSWITCH=0 nor turning the option back off could undo it. The
        # operator's own escape routes both ran through code that was not being reached.
        # A total outage that survives the documented recovery is worse than the leak the
        # preserve was protecting against.
        #
        # So the transient branch gets a budget. Within it, changing nothing is right —
        # a UniFi reprovision resolves in a pass or two. Past it, this is not a race we
        # lost, it is a state we are in, and it is handled as one.
        local rfails; rfails=$(state_num resolve_fails)
        if [ "$KILLSWITCH" = 1 ]; then
            preserve_live_marking
        elif ! tunnel_unusable "$VPN_IFACE" && [ "$rfails" -lt "$RESOLVE_FAIL_BUDGET" ]; then
            state_set resolve_fails "$(( rfails + 1 ))"
            preserve_live_marking
            if warn_changed transient "$VPN_IFACE"; then
                warn "could not read UniFi's routing policy for $VPN_IFACE this pass, but the"
                warn "interface is up and still has a route — treating it as a transient read"
                warn "during a UniFi reprovision and leaving the existing marking in place."
            fi
        else
            # Say which of the two it is, rather than asserting one and retracting it
            # in a following paragraph.
            local why="is down"
            tunnel_unusable "$VPN_IFACE" || why="is up, but its routing policy cannot be read"
            if warn_changed ks0_down "$VPN_IFACE:$why"; then
                warn "the kill switch is OFF and $VPN_IFACE $why, so the marking is being"
                warn "removed too — otherwise traffic would keep being steered into a table"
                warn "with no route and be discarded, which is not what turning the kill"
                warn "switch off asks for. YOUR TRAFFIC NOW LEAVES BY THE NORMAL WAN, in the"
                warn "clear, from your home address. Set KILLSWITCH=1 in $CONF to fail closed"
                warn "again once you are back on your feet."
            fi
            # Past the budget the wording above is wrong — the interface may be perfectly
            # up, and the real problem is that its policy cannot be read. Say which.
            # Gated like every other permanent-state explanation: this branch is by
            # definition reached on EVERY pass once the budget is spent, so an ungated
            # warn here is precisely the flood the whole warn_changed mechanism exists
            # to prevent — added, ironically, by the fix for the unbounded preserve.
            if [ "$rfails" -ge "$RESOLVE_FAIL_BUDGET" ] && ! tunnel_unusable "$VPN_IFACE" &&
               warn_changed unreadable_policy "$VPN_IFACE"; then
                warn "(its policy has been unreadable for at least $rfails consecutive"
                warn " passes, so this is no longer treated as transient. Check 'vpn-pbr"
                warn " list' and 'ip rule show' — UniFi may be publishing a rule shape"
                warn " this tool refuses to trust.)"
            fi
        fi
    else
        explain "=== THE STEERING ITSELF — this is your original commands"
        explain "The RETURNs for your LAN ranges, then MARK $MARK/$MASK, exactly as you"
        explain "had them, with one ordering change and one addition:"
        explain "  * ORDER. Yours ran '-I PREROUTING' for the MARK with no position"
        explain "    number, and -I with no number means position 1 — so the MARK landed"
        explain "    ABOVE your three RETURNs and every packet was marked before they"
        explain "    were ever consulted. (You did not notice because ip rule priority"
        explain "    32000 consults 'main' before the fwmark rule at 32508, so LAN"
        explain "    traffic routed correctly anyway and the mark was simply ignored.)"
        explain "    Here the RETURNs are genuinely above the MARK, so they do what"
        explain "    their shape suggests."
        # CLAIM IT ONLY IF IT IS TRUE OF THIS GATEWAY. This line described the
        # built-in default rather than the running config, and said "ADDED:
        # -d 224.0.0.0/4" on the operator's own device while the rules printed
        # immediately below it contained no such exemption — their BYPASS_NETS had been
        # seeded from an older config.example that predated it, and deploy.sh never
        # overwrites an existing config. Same class as the mis-captioned NAT block: a
        # teaching mode that describes what the code USUALLY does rather than what this
        # run will do is worse than silence, because the reader is checking the prose
        # against the commands and will trust the prose.
        case " $BYPASS_NETS " in
            *" 224.0.0.0/4 "*)
                explain "  * ADDED: -d 224.0.0.0/4, so LAN service discovery (mDNS/Bonjour)"
                explain "    keeps working over the tunnel." ;;
            *)
                explain "  * NOTE: your BYPASS_NETS has no 224.0.0.0/4, so multicast from the"
                explain "    tunnel is NOT exempt and the guard will drop it — LAN service"
                explain "    discovery (mDNS/Bonjour) will not work over the tunnel. The"
                explain "    built-in default includes it; add it to BYPASS_NETS in $CONF"
                explain "    if you want it." ;;
        esac
        HOOK_MATCHES=$(for s in $WGSRV; do printf -- '-i %s\n' "$s"; done)
        DESIRED=$(pre_spec); sync_chain 4 mangle "$PRE_CHAIN" PREROUTING insert
        LIVE_PRE=$SYNC_TARGET

        explain "=== CONNMARK RESTORE — your last command, with two guards added"
        explain "Yours was: -t mangle -A OUTPUT -j CONNMARK --restore-mark"
        explain "It has no condition and no mask, so it fires on EVERY packet the"
        explain "gateway originates and overwrites the WHOLE 32-bit mark word with the"
        explain "connection's stored mark — usually zero. That erases UniFi's own"
        explain "routing bits, including the bit-16 blackhole selector, on all of the"
        explain "router's own traffic. Here it is masked to $MASK (only UniFi's"
        explain "policy field, which is the part that is ours) and gated behind"
        explain "'-m connmark ! --mark 0x0/$MASK', so it touches only packets"
        explain "belonging to a connection we actually marked."
        HOOK_MATCHES=""
        DESIRED=$(out_spec); sync_chain 4 mangle "$OUT_CHAIN" OUTPUT append
        LIVE_OUT=$SYNC_TARGET

        # NAT onto the tunnel's own address; without it the far side sees private
        # client addresses and drops the traffic. Matched on the mark so it applies
        # only to traffic this tool steered. A single rule, so it is synced directly:
        # insert the wanted one if absent, and retire_stale removes any predecessor.
        #
        # LIVE_NAT is the ONE remaining exact-text comparison against `iptables-save`
        # output, so it must be spelled the way SAVE renders the rule, not the way we
        # typed it. libxt_mark's save routine is, verbatim:
        #     printf("--mark 0x%x", info->mark);
        #     if (info->mask != UINT32_MAX) printf("/0x%x", info->mask);
        # i.e. lowercase hex always, and the mask omitted entirely when it is full.
        # canon_mark already guarantees the lowercase-hex half; this line handles the
        # omitted-mask half. Get either wrong and the comparison fails on every pass
        # for ever — permanent false "NOT HEALTHY" plus a nat-table rewrite and a
        # /data write every WATCH_INTERVAL. See the note above canon_mark.
        # THE HEADING IS PRINTED ONLY IF A COMMAND FOLLOWS IT.
        #
        # It used to print unconditionally, ahead of the test below. On a gateway whose
        # NAT rule is already correct nothing is emitted, so the heading was immediately
        # followed by retire_stale's teardown — and an operator reading the preview saw
        # a dozen `-D`/`-F`/`-X` commands captioned "=== NAT — your MASQUERADE command".
        # Observed on the real device the first time --explain --force ran there.
        #
        # That matters more here than anywhere else: README section 4 tells the
        # operator this preview IS the script that runs, and --explain exists purely to
        # teach them what each block does. A caption over the wrong commands is worse
        # than no caption, because it is believed.
        local nat_mark="$MARK/$MASK"
        [ "$MASK" = "$MARK_FULL_MASK" ] && nat_mark="$MARK"
        LIVE_NAT=$(printf -- '-A POSTROUTING -o %s -m mark --mark %s -m comment --comment %s -j MASQUERADE' \
                   "$VPN_IFACE" "$nat_mark" "$TAG")
        local nathay
        nathay=$'\n'"$(snap_of 4 nat)"$'\n'
        # --force means "rebuild even if it already looks correct", and the NAT rule was
        # the one thing it did not cover, because this test sits outside sync_chain where
        # FORCE is honoured. An operator using --force to repair a suspect firewall got
        # every chain rebuilt and this rule left alone.
        if [ "$FORCE" = 1 ] || [[ $nathay != *$'\n'"$LIVE_NAT"$'\n'* ]]; then
            explain "=== NAT — your MASQUERADE command, unchanged but tagged"
            explain "Identical to yours apart from '--comment vpnpbr', which is how every"
            explain "rule this tool owns is recognised later for repair and removal. It"
            explain "rewrites the source address of steered traffic to $VPN_IFACE's own"
            explain "address; without it NordVPN's exit server has nowhere to send replies."
            # -D first under --force: without it a rebuild would leave the existing rule
            # in place and insert a second identical one at position 1 on every run.
            [ "$FORCE" = 1 ] && ipt -t nat -D POSTROUTING -o "$VPN_IFACE" \
                -m mark --mark "$MARK/$MASK" -m comment --comment "$TAG" -j MASQUERADE 2>/dev/null
            ipt -t nat -I POSTROUTING 1 -o "$VPN_IFACE" -m mark --mark "$MARK/$MASK" \
                -m comment --comment "$TAG" -j MASQUERADE || SYNC_FAILED=1
        else
            explain "=== NAT — your MASQUERADE command is already present and correct,"
            explain "so nothing is emitted for it here."
        fi

        if [ "$MSS_CLAMP" = 1 ]; then
            HOOK_MATCHES=$(for s in $WGSRV; do printf -- '-i %s -o %s\n' "$s" "$VPN_IFACE"; done)
            DESIRED=$(mss_spec); sync_chain 4 mangle "$MSS_CHAIN" FORWARD insert
            LIVE_MSS=$SYNC_TARGET
        fi
    fi

    # NEVER RETIRE ANYTHING AFTER A FAILED INSTALL.
    #
    # retire_stale is what deletes the previous slot's jumps. Running it when the
    # replacement did not fully install is the difference between "the old rules are
    # still there and we retry in 30 seconds" and "FORWARD now jumps to nothing at
    # all". The review reproduced the second: one command lost to the xtables lock,
    # the old jump deleted straight afterwards, "applied" logged, exit 0, and the
    # traveller browsing from the home IP with nothing dropped and nothing recorded.
    #
    # DRY-RUN AND EXECUTE DIVERGE ONLY ON THE FAILURE PATH, and only in these ways.
    # A preview cannot know that a command is going to fail, so it always shows the
    # complete, successful plan. When a command IS refused, execute:
    #   (a) skips retire_stale, so it emits FEWER commands than the preview; and
    #   (b) emits `-F` and `-X` against the half-built slot, which the preview does
    #       NOT contain — cleanup of a chain the preview also created, and the one
    #       case where execute emits something extra.
    # An earlier version of this comment claimed execute never emits anything the
    # preview lacked. That was not true, and a claim about a safety property is worth
    # more when it is exact than when it is reassuring. Both behaviours are safe: (a)
    # leaves a stale rule the next pass removes, (b) removes a chain nothing points at.
    if [ "$SYNC_FAILED" = 0 ]; then
        explain "=== REMOVING THE PREVIOUS COPY (the other A/B slot)"
        explain "Everything above built into one slot; these commands unhook and delete"
        explain "the slot it replaced. They run LAST and only if every install above"
        explain "succeeded, so a failed pass leaves the working rules in place rather"
        explain "than deleting them and having nothing to put back."
        retire_stale
    else
        warn "skipping retirement of the previous rules because this pass did not"
        warn "install cleanly; they stay in force and the next pass will retry."
    fi
    return "$SYNC_FAILED"
}

# =============================================================================
# Teardown
# =============================================================================

# Remove everything. Unlike sync_all this is unconditional: the goal is absence, and
# absence cannot be reached by comparison. Deleting by full rule specification rather
# than by line number is safe against UniFi editing the same chains concurrently.
purge_hooks() {
    local table line chain
    for table in mangle nat filter; do
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            # shellcheck disable=SC2086
            set -- $line              # $1="-A"  $2=chain  rest=rule spec
            chain=$2; shift 2
            ipt -t "$table" -D "$chain" "$@" 2>/dev/null
        done <<<"$(tagged_builtin_rules 4 "$table")"
    done
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        # shellcheck disable=SC2086
        set -- $line
        chain=$2; shift 2
        ipt6 -t filter -D "$chain" "$@" 2>/dev/null
    done <<<"$(tagged_builtin_rules 6 filter)"
}

purge_chains() {
    LIVE_PRE="" LIVE_OUT="" LIVE_MSS="" LIVE_FWD="" LIVE_FWD6=""
    retire_chains
}

clear_all() { purge_hooks; purge_chains; }

# =============================================================================
# Subcommands
# =============================================================================

list_row() {                         # <iface> <state> <addr> <table> <mark> <usable> <name>
    # Column widths are sized for REAL UniFi output. Routing tables here are not
    # numbers: on a UDM SE they are named after the interface, e.g. `178.wgclt4`,
    # which overflowed an earlier 8-character column and pushed every later column
    # out of alignment. NAME is last and unpadded so a long provider hostname simply
    # extends rather than breaking the table.
    printf '%-12s %-5s %-15s %-14s %-20s %-6s %s\n' "$@"
}

cmd_list() {
    invalidate_caches
    # Load the snapshots HERE, in this shell, before the loop.
    #
    # This is not redundant with the lazy loading inside load_caches. Below, both
    # `$(discover_tables_for_iface ...)` and `$(iface_label ...)` run inside COMMAND
    # SUBSTITUTIONS, which are subshells. A variable assigned in a subshell is
    # discarded when it exits, so a cache populated in there is thrown away
    # immediately and the next interface re-runs the whole dump — which is precisely
    # the per-interface cost the cache was added to remove. The caching looked
    # correct and silently did nothing; an assertion that `wg` is called exactly once
    # is what exposed it.
    #
    # Subshells DO inherit the parent's variables, so loading here means every later
    # load_caches call sees CACHE_LOADED=1 and returns immediately.
    load_caches
    load_wg_cache
    load_unifi_names
    local ifc addr t m srv others=""
    list_row IFACE STATE ADDRESS TABLE FWMARK USABLE 'NAME / ENDPOINT'
    for ifc in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
        addr=$(ip -4 -o addr show dev "$ifc" 2>/dev/null | awk '{print $4}' | paste -sd, -)
        t="" m=""
        for t in $(discover_tables_for_iface "$ifc"); do
            m=$(rule_mark_for_table "$t"); [ -n "$m" ] && break
        done

        if printf '%s' "$ifc" | grep -qE "$CANDIDATE_RE"; then
            list_row "$ifc" \
                "$(iface_up "$ifc" && echo UP || echo DOWN)" \
                "${addr:--}" "${t:--}" "${m:--}" \
                "$([ -n "$m" ] && echo yes || echo no)" \
                "$(iface_label "$ifc")"
            continue
        fi

        # Not a recognised VPN client name, but UniFi has built policy routing for
        # it. Never hide that: an unrecognised name is exactly how a usable tunnel
        # went missing before. Inbound server interfaces are excluded because
        # selecting one as the *outbound* target would be a routing loop.
        if [ -n "$m" ]; then
            srv=0
            for x in $WGSRV; do [ "$x" = "$ifc" ] && srv=1; done
            [ "$srv" = 1 ] && continue
            others="$others$ifc|$(iface_up "$ifc" && echo UP || echo DOWN)|${addr:--}|$t|$m
"
        fi
    done

    if [ -n "$others" ]; then
        echo
        echo "Other interfaces that have a UniFi routing policy (not named like a VPN"
        echo "client). Usually your WAN — routing the tunnel there is the leak this tool"
        echo "exists to prevent — but check, in case a tunnel uses a naming scheme this"
        echo "tool does not recognise:"
        # SAY WHY IT IS DOWN HERE, because "not a VPN client" is sometimes just wrong.
        #
        # This table is a safety net for names the tool does not recognise, and on the
        # operator's own gateway it caught a real one — `tunovpnc2`, a working OpenVPN
        # client with its own routing policy, listed as "not a VPN client". The cause
        # was a stale CANDIDATE_RE in their config, seeded from an older config.example
        # that predated the built-in pattern gaining `tunovpnc`. deploy.sh never
        # overwrites an existing config, so the stale value survived every upgrade.
        #
        # The tool had everything it needed to say so and said the opposite. A name that
        # the BUILT-IN pattern accepts and the operator's does not is not an unknown
        # interface — it is a tunnel their own config is hiding, and that is a different
        # sentence with a different remedy. validate_candidate_re() cannot catch this,
        # because it only checks that the SELECTED interface matches; a pattern that
        # hides some OTHER tunnel passes it.
        local why
        printf '%s' "$others" | while IFS='|' read -r a b c d e; do
            [ -n "$a" ] || continue
            why='not a VPN client'
            if [ "$CANDIDATE_RE" != "$CANDIDATE_RE_FALLBACK" ] &&
               printf '%s\n' "$a" | grep -qE "$CANDIDATE_RE_FALLBACK" >/dev/null 2>&1; then
                why='EXCLUDED BY YOUR CANDIDATE_RE'
            fi
            list_row "$a" "$b" "$c" "$d" "$e" 'n/a' "$why"
        done
        if printf '%s' "$others" | cut -d'|' -f1 |
           grep -qE "$CANDIDATE_RE_FALLBACK" >/dev/null 2>&1 &&
           [ "$CANDIDATE_RE" != "$CANDIDATE_RE_FALLBACK" ]; then
            echo
            echo "One or more of those DO look like VPN clients, and are only listed here"
            echo "because CANDIDATE_RE in $CONF is narrower than this tool's built-in"
            echo "pattern. If you did not set it deliberately, remove that line and let the"
            echo "built-in apply:  sed -i '/^CANDIDATE_RE=/d' $CONF"
        fi
    fi

    echo
    echo "Currently selected: ${VPN_IFACE:-<none>}   (config: $CONF)"
    echo
    echo "NAME / ENDPOINT is, in order of preference: a LABEL_<iface> you set in the"
    echo "config; the reverse-DNS name of the tunnel's WireGuard endpoint (commercial"
    echo "providers encode the location, e.g. us9876.nordvpn.com); or the raw endpoint"
    echo "address. Set RESOLVE_NAMES=0 to skip the DNS lookups."
    echo
    echo "Interface NUMBERING CHANGES when clients are removed and re-added, so an"
    echo "interface name written down months ago may now be a different tunnel. Trust"
    echo "the name/endpoint and the address, not the interface number."
    echo
    echo "USABLE=no means UniFi has not created a usable policy-routing table for that"
    echo "tunnel — either no Traffic Route uses it, or its table holds only a blackhole"
    echo "route because the client is down. Give it something to route in the UI, or set"
    echo "MARK_OVERRIDE in the config."
}

cmd_use() {
    local iface=${1:-}
    [ -n "$iface" ] || die "usage: vpn-pbr use <iface>   (see: vpn-pbr list)"
    # Held across the config rewrite AND the apply that follows, so a watchdog pass
    # cannot land between the two and apply rules for a tunnel we are mid-switch
    # away from. take_lock is re-entrant, so cmd_apply's own call is a no-op.
    take_lock || return 1
    iface_exists "$iface" || die "no such interface: $iface (see: vpn-pbr list)"
    # See the note above vpn_iface_sane(). This used to be a warning that continued
    # anyway, which meant `use eth8` wrote the WAN into persistent storage and built
    # the leak. The one deliberate override is ALLOW_NON_VPN_IFACE=1 in the config.
    # Deliberately NOT overridable with --force. --force is a per-invocation flag, and
    # the thing being decided here gets written to persistent storage and re-applied
    # unattended at every boot — an opt-in that only exists for the length of one
    # command cannot authorise a state that outlives it. ALLOW_NON_VPN_IFACE lives in
    # the same file as VPN_IFACE, so the two are read together for ever after.
    if ! vpn_iface_sane "$iface"; then
        explain_non_vpn_iface "$iface"
        warn "Refusing to switch; ${VPN_IFACE:-the current setting} is unchanged."
        return 1
    fi

    # REFUSE TO SWITCH TO A TUNNEL THAT CANNOT CARRY TRAFFIC.
    #
    # The review reproduced what used to happen instead: the config was rewritten
    # first, apply then took the degraded branch, and the result was a guard
    # exempting the NEW interface while the marking and NAT still steered to the OLD
    # one. Every internet-bound packet from the tunnel matched neither, hit the
    # guard's DROP, and the operator — abroad — had no internet and a config on
    # persistent storage that reproduced the same state on every reboot.
    #
    # Writing the config only after the target is known to be usable keeps the last
    # working configuration intact, so the failure is "that switch did not happen"
    # rather than "the network is down until I work out why".
    invalidate_caches; invalidate_snapshot
    if ! resolve_mark "$iface"; then
        warn "$iface has no usable UniFi routing policy right now."
        warn "That usually means either no Traffic Route sends anything through it,"
        warn "or the client is down and its table holds only a blackhole route."
        warn "Refusing to switch: keeping ${VPN_IFACE:-the current setting} so you are"
        warn "not left with a half-switched configuration. Check: vpn-pbr list"
        warn "Override with MARK_OVERRIDE in $CONF if you know the mark."
        return 1
    fi

    if [ "$DRYRUN" = 1 ]; then
        note "would write VPN_IFACE=$iface to $CONF"
    else
        mkdir -p "$BASE"
        if [ -r "$CONF" ]; then
            local tmp="$CONF.tmp.$$"
            { grep -v '^VPN_IFACE=' "$CONF"; printf 'VPN_IFACE=%s\n' "$iface"; } > "$tmp"
            mv -f "$tmp" "$CONF"
        else
            printf 'VPN_IFACE=%s\n' "$iface" > "$CONF"
        fi
        log "selected outbound VPN interface: $iface"
    fi
    VPN_IFACE=$iface
    cmd_apply
}

cmd_apply() {
    # The lock is taken BEFORE the snapshot is read. A plan computed from a snapshot
    # that another writer can invalidate underneath us is exactly the collision the
    # lock exists to prevent — see the note above take_lock().
    take_lock || return 1

    # RE-READ THE DISABLE FLAG, UNDER THE LOCK, BEFORE PLANNING ANYTHING.
    #
    # This is what makes `clear` an escape hatch rather than a suggestion. The
    # watchdog reads `disabled` once at the top of a pass and then spends one to two
    # seconds inside healthy() — four full `iptables-save` dumps of UniFi's ruleset,
    # a resolve_mark, a whole dry-run sync — all of it WITHOUT the lock, because it is
    # read-only. A `clear` that lands anywhere in that window was guaranteed to be
    # undone: it took the lock, wrote disabled=1, removed every rule, verified the
    # firewall was empty and told the operator so; then the watchdog's healthy() (which
    # had read the pre-clear firewall) returned false, cmd_apply took the now-free lock,
    # never looked at the flag again, and put the whole ruleset back — DROP rule
    # included — and then set disabled BACK to 0, fully re-arming the tool.
    #
    # The person this happens to is abroad with no internet, has just run the one
    # command the documentation gives them, and has been told it worked. An earlier
    # round moved the flag write to BEFORE the rule removal and I recorded that as the
    # fix; it was not. It closed the small window inside clear_all and left the much
    # larger one inside healthy() wide open. Re-reading here closes it properly,
    # because the lock serialises us against clear: by the time we hold it, either
    # clear has not started (and will run after us, winning) or it has finished (and
    # the flag it wrote is the value we are about to read).
    #
    # Only the watchdog honours the flag. A human typing `apply` or `use` is explicitly
    # asking to re-engage, and that is the documented way back from `clear`.
    #
    # Returns 3, not 0. "I deliberately did nothing" is not "I applied successfully",
    # and the caller can tell them apart only if they are different. With 0 here, a
    # `clear` landing in the window between the watchdog's own disabled check and this
    # one made the watchdog log "apply succeeded again after N failed attempt(s)" and
    # reset its failure counter — announcing a repair that had explicitly not happened,
    # to an operator who had just asked for everything to be switched off. 3 is used
    # rather than 1 so it also cannot be mistaken for a failure worth retrying.
    if [ "$APPLY_FROM_WATCHDOG" = 1 ] && [ "$(state_num disabled)" = 1 ]; then
        return 3
    fi

    invalidate_caches
    invalidate_snapshot
    load_caches                  # populate in THIS shell — see the note in cmd_list
    # A plan built from a firewall we could not read is a plan to flush live chains.
    if ! load_snapshot; then
        state_set degraded 1
        return 1
    fi
    [ -n "$VPN_IFACE" ] || die "no outbound VPN selected. Run: vpn-pbr list, then vpn-pbr use <iface>"
    # An empty WGSRV cannot express any intent, and silently means something dangerous.
    # HOOK_MATCHES is built by looping over $WGSRV, so with no names the loop produces
    # one EMPTY match and the guard is hooked into FORWARD unconditionally — catching
    # all forwarded traffic, not just the tunnel's. retire_stale then removes it in the
    # same pass because nothing references it, so the gateway oscillates between
    # over-guarded and unguarded every interval. Refuse, in the same shape as the
    # missing-tunnel refusal above.
    # Any whitespace, not just spaces: a WGSRV of a single tab passed `${WGSRV// /}`
    # and went on to build the interface-less catch-all guard this check exists to stop.
    # REFUSE, BUT DO NOT SHOUT ON EVERY PASS. This is a permanent config error and the
    # watchdog retries for ever, so an ungated die() writes the same two lines to the
    # journal every WATCH_INTERVAL — the flood this file has now fixed four times.
    # `status` reports it in full whenever asked, which is where an operator looks.
    case "$WGSRV" in
        # RE-ARM HERE, not only on a fully successful apply. Every other key in
        # WARNED_KEYS is cleared at the point its OWN condition ends, because the
        # success sweep is unreachable on a gateway whose applies keep failing for a
        # second reason — a missing interface, a bad VPN_IFACE. Without this, the
        # sequence "empty -> fixed but still failing -> empty again" leaves the stored
        # signature ($CONF, which never changes) intact, warn_changed sees no change,
        # and the journal never mentions the empty WGSRV again for the life of the
        # gateway — while status tells the operator to diagnose from that journal.
        *[![:space:]]*) clear_warned_key wgsrv_empty ;;
        *)  # A NON-EMPTY signature. warn_changed compares against state_get, which
            # returns "" for a key that was never set — so an empty signature makes
            # "never warned" and "already warned" indistinguishable, and the explanation
            # is suppressed the very first time. Any stable non-empty value works; the
            # config path is the one thing the operator would need to act on.
            if warn_changed wgsrv_empty "$CONF"; then
                warn "WGSRV is empty in $CONF, so there is no inbound interface to protect."
                warn "Set it to your WireGuard server interface, e.g. WGSRV=\"wgsrv1\", then"
                warn "run 'vpn-pbr apply'. Nothing was installed and nothing was removed."
            fi
            state_set degraded 1
            state_set degraded_reason "WGSRV is empty in $CONF"
            return 1 ;;
    esac

    # See the note above vpn_iface_sane(). The config file can be hand-edited, and the
    # boot hook applies it with nobody watching, so the check cannot live only in
    # cmd_use. Refusing installs nothing, which leaves traffic where it would be if
    # the tool were not installed at all — unprotected, but not actively NATed out of
    # the home WAN and certified healthy, which is what building these rules for a WAN
    # interface would do.
    if ! vpn_iface_sane "$VPN_IFACE"; then
        # Permanent until someone edits the config, and the watchdog retries for ever,
        # so this explanation is said once per distinct interface — see warn_changed().
        if warn_changed nonvpn "$VPN_IFACE"; then
            explain_non_vpn_iface "$VPN_IFACE"
            warn "Refusing to apply. Nothing was installed and nothing was removed."
        fi
        state_set degraded 1
        state_set degraded_reason "non-VPN interface $VPN_IFACE"
        return 1
    fi
    # The interface is acceptable, so re-arm that explanation independently of whether
    # the rest of this apply succeeds — see rule 2 above warn_changed().
    clear_warned_key nonvpn

    # A SERVER INTERFACE THAT DOES NOT EXIST YET IS NOT THE SAME AS A TYPO — BUT WE
    # CANNOT TELL THEM APART, SO DO THE SAFE THING FOR BOTH.
    #
    # This used to refuse the entire apply the moment any name in WGSRV was absent,
    # which was fail-CLOSED in intent and fail-OPEN in effect, because refusing means
    # installing nothing: no guard, no marking, no NAT. The review reproduced both
    # halves of the damage.
    #
    #  * At every boot. udm-boot fires at network-online.target, but UniFi builds the
    #    WireGuard server interfaces later, from the network application. So the first
    #    watchdog pass refused and installed nothing. wgsrv1 then appeared, the
    #    traveller's client re-handshook within seconds, and for up to a whole
    #    WATCH_INTERVAL every packet was unmarked, matched UniFi's catch-all
    #    `32766: from all lookup 201.eth8` and left by the home WAN — no DROP, nothing
    #    logged. Once per reboot, and once per UniFi provision that rebuilds the
    #    tunnel. README section 3 explicitly promises the opposite: that the hook
    #    starts a watchdog rather than a one-shot apply because "it waits and retries".
    #    It waited, but it was not protecting anything while it waited.
    #
    #  * Permanently, with more than one server. config.example advertises
    #    WGSRV="wgsrv1 tlprt0" to include Teleport. Turn Teleport off and tlprt0 goes
    #    away; wgsrv1 is fine and carrying traffic. Nothing happens until UniFi next
    #    rebuilds its firewall and wipes our chains — and from that moment the
    #    watchdog refused for ever, so wgsrv1 had no guard and no marking, indefinitely.
    #
    # Installing rules for a name that does not exist yet is safe and is the whole
    # answer: netfilter matches an interface by NAME, as a string; it does not resolve
    # a device. `iptables -A FORWARD -i nosuchdev0 -j DROP` is accepted (verified on
    # iptables 1.8.11/nf_tables), matches nothing while the device is absent, and
    # starts matching the instant it appears. So the guard is already in FORWARD
    # before the interface can carry its first packet, which closes the boot window
    # completely rather than narrowing it.
    #
    # What we must NOT do is call that success. A name that never appears is a typo,
    # and the original fail-closed reasoning still stands: a configuration that cannot
    # work must not log "applied" or report HEALTHY. So we install, and then return
    # failure at the bottom — the watchdog keeps retrying (cheaply: once converged,
    # each pass emits nothing), `status` says NOT HEALTHY, and the operator is told
    # exactly which name to check.
    local s missing=""
    for s in $WGSRV; do iface_exists "$s" || missing="$missing $s"; done
    # Said once per distinct set of missing names. At boot this is transient (UniFi
    # has not built the interfaces yet) and resolves within a pass or two; with a typo
    # it is permanent and the watchdog retries for ever. warn_changed() covers both:
    # the boot case prints once and then stops when the names appear, and the typo case
    # prints once instead of ~40,000 times a day. `status` still reports it every time
    # it is asked. See the note above warn_changed().
    if [ -n "$missing" ] && warn_changed wgsrv_missing "$missing"; then
        warn "inbound server interface(s) do not exist yet:$missing"
        warn "Installing the guard and marking for them ANYWAY — netfilter matches an"
        warn "interface by name, so the rules are in force the moment UniFi creates it."
        warn "That is deliberate: at boot this script runs before UniFi builds the"
        warn "tunnels, and an unprotected gap there is a real leak."
        warn "This apply will still report FAILURE, because a name that never appears is"
        warn "a typo. Check WGSRV in $CONF against: ip -o link show | grep -E 'wgsrv|tlprt'"
    fi
    [ -n "$missing" ] || clear_warned_key wgsrv_missing

    if ! resolve_mark "$VPN_IFACE"; then
        # Degraded: UniFi has published no usable policy for this tunnel (it may be
        # down, in which case its table holds only a blackhole route). Install the
        # guard so traffic fails closed, and keep retrying. sync_all emits nothing
        # when the guard is already correct, so this costs no mutations per poll.
        #
        # What sync_all does from here depends on KILLSWITCH and on whether the tunnel
        # is really unusable — see the branch above tunnel_unusable(). Do not claim a
        # guard was installed: with KILLSWITCH=0 none is, and the review found this very
        # line asserting one in exactly that path.
        if warn_changed unresolved "$VPN_IFACE:$KILLSWITCH"; then
            if [ "$KILLSWITCH" = 1 ]; then
                warn "no UniFi routing policy found for $VPN_IFACE yet — leak guard is installed"
                warn "and traffic is failing CLOSED until the tunnel returns."
            else
                warn "no UniFi routing policy found for $VPN_IFACE yet, and KILLSWITCH=0, so NO"
                warn "leak guard is installed — traffic is NOT protected while this persists."
            fi
        fi
        MARK="" MASK="" TABLE=""
        sync_all
        state_set applied_mark ""
        state_set applied_iface "$VPN_IFACE"
        state_set degraded 1
        state_set degraded_reason "no routing policy for $VPN_IFACE"
        return 1
    fi

    # Resolution succeeded, so the three explanations about it not succeeding are
    # re-armed now — NOT at the bottom of a fully successful apply. A gateway with a
    # permanently missing WGSRV name never reaches the bottom, and its tunnel dropping,
    # recovering and dropping again must still be reported each time.
    clear_warned_key unresolved
    clear_warned_key transient
    clear_warned_key unreadable_policy
    clear_warned_key ks0_down
    state_set resolve_fails 0

    # No early-exit check any more, and no clear_all. sync_all is itself the
    # comparison: it emits only what differs from the live snapshot, so an
    # already-correct gateway produces an empty plan, and a changed setting (a
    # widened BYPASS_NETS, KILLSWITCH=0, a new mark) produces exactly the mutations
    # that setting implies. --force skips only the "already correct" decision, inside
    # sync_chain, and deliberately leaves the snapshot intact — see the note there for
    # what blanking it used to cost.

    # EXPLAIN=0 is load-bearing here, not tidiness: this preview is consumed by the
    # emptiness test below, and a --explain heading is output. See explain().
    local plan; plan=$(DRYRUN=1 EXPLAIN=0 sync_all 2>/dev/null)
    if [ -z "$plan" ]; then
        # RE-ENGAGE THE WATCHDOG EVEN WHEN THERE IS NOTHING TO INSTALL. `clear` sets
        # disabled=1 and the documented way back is `apply` — but if the rules happen
        # to still be correct (clear failed, or someone re-added them), this fast path
        # used to return before clearing the flag, so the documented recovery silently
        # did nothing and the watchdog stayed asleep for good.
        state_set disabled 0
        # CLEAR `degraded` HERE TOO. It is set by three paths and used to be cleared by
        # exactly one — the full success path below — so a single transient failure
        # (one `iptables-save` losing a race with a UniFi firewall reload) latched it
        # on for ever. Nothing had been touched, so the very next pass found the
        # gateway healthy and never called cmd_apply again; `status` then printed
        # "HEALTHY" and "degraded=1" together, permanently, and even the documented
        # recovery — running `apply` by hand — landed on this fast path, said "nothing
        # to do", and left the bit set. `degraded` is the tool's only persistent "has
        # this gateway been in trouble" signal, and a signal that never clears cannot
        # distinguish a gateway that is fine now from one that is broken. An apply that
        # concludes "already correct" IS a successful apply, so it says so.
        # state_set short-circuits on an unchanged value, so this costs no flash write.
        note "already correct for $VPN_IFACE (mark $MARK/$MASK) — no commands needed"
        # THE LOG LINE IS GATED ON `missing` TOO, and that is not tidiness.
        #
        # With a WGSRV name that never appears, healthy() fails every pass, so cmd_apply
        # runs every pass; the rules are converged, so the plan is empty; so this line
        # fired every 30 seconds for ever — the very flood the warn_changed() paragraph
        # above claims to have stopped, and worse, it said "already correct" about a
        # gateway that is NOT correct and is reporting failure two lines later. The
        # missing-interface state is already carried by `status`, by degraded_reason, and
        # by cmd_watch's backed-off "apply incomplete (N consecutive)" line, so staying
        # quiet here loses nothing and stops contradicting ourselves.
        if [ -z "$missing" ]; then
            state_set degraded 0; state_set degraded_reason ""; clear_warned
            [ "$DRYRUN" = 1 ] || log "already correct for $VPN_IFACE (mark $MARK/$MASK) — nothing to do"
            return 0
        fi
        state_set degraded 1
        state_set degraded_reason "missing server interface(s)$missing"
        return 1
    fi

    # SUCCESS IS NOT ASSUMED. Every mutation's exit status now reaches here, and a
    # run that could not install what it intended must not record itself as applied
    # or tell the operator it succeeded — that combination is what let a gateway sit
    # with no leak guard while `status` and the log both read normally.
    if ! sync_all; then
        state_set degraded 1
        warn "apply did NOT complete: some netfilter commands were refused."
        warn "The previous rules were left in place. Re-run 'vpn-pbr apply', or check"
        warn "whether UniFi is reloading its firewall right now (journalctl -t vpn-pbr)."
        return 1
    fi

    state_set applied_mark "$MARK/$MASK"
    state_set applied_iface "$VPN_IFACE"
    state_set applied_table "$TABLE"
    state_set disabled 0         # an explicit apply re-engages the watchdog after `clear`

    # The rules went in cleanly, but if a configured server interface still does not
    # exist, they match nothing. Report that as failure — see the long note above.
    if [ -n "$missing" ]; then
        state_set degraded 1
        warn "rules installed, but server interface(s)$missing still do not exist, so"
        warn "nothing matches them yet. Not reporting success until they appear."
        return 1
    fi

    state_set degraded 0
    state_set degraded_reason ""
    # A fully successful apply forgets every "said it once" suppression, so a fault
    # that recurs after a period of health is reported afresh rather than swallowed
    # by a note we made hours ago. See the note above warn_changed().
    clear_warned
    state_set applies "$(( $(state_num applies) + 1 ))"
    log "applied: $WGSRV -> $VPN_IFACE (table $TABLE, mark $MARK/$MASK, killswitch=$KILLSWITCH)"
}

# `clear` must not be silently undone by the watchdog. The review reproduced that:
# the documented escape hatch removed every rule and the watchdog reinstated them
# within WATCH_INTERVAL, so an operator trying to get their network back had no way
# to succeed short of guessing that the service also had to be stopped. Clearing now
# sets a disable flag the watchdog honours, and `apply`/`use` clear it again.
cmd_clear() {
    take_lock || return 1

    # DISARM THE WATCHDOG BEFORE TOUCHING A SINGLE RULE, not after.
    #
    # The old order was clear_all, then the flag. clear_all is dozens of separate
    # iptables execs — hundreds of milliseconds to seconds against UniFi's ruleset —
    # and a watchdog pass that began during it still read disabled=0, found the
    # half-removed ruleset unhealthy, and put EVERYTHING back, DROP rule included.
    # The flag then landed and permanently stopped the watchdog from ever repairing
    # or removing anything again. The operator, abroad and cut off, was told "all
    # vpn-pbr rules removed", still had no internet, and the only escape was guessing
    # that `clear` must be run a second time. The escape hatch has to disarm the
    # thing that fights it before it starts, or it is not an escape hatch.
    # IF THE FLAG WILL NOT PERSIST, SOLVE THE PROBLEM RATHER THAN REPORTING IT.
    #
    # The first version simply refused, and printed "stop the watchdog and run clear
    # again" as the remedy. But the reason the flag will not persist is that /data is
    # full or read-only — and running `clear` again would fail at exactly the same
    # line, so the advice was a loop. Meanwhile the person reading it is abroad with no
    # internet, which is the worst possible moment to hand someone a remedy that does
    # not work. Stopping the service achieves what the flag was for — the watchdog
    # cannot undo the clear if it is not running — so do that, verify it, and only
    # refuse if it genuinely could not be stopped.
    # Dry-run cannot reach the fallback below (state_set returns 0 early), so the
    # preview would never mention it. Say so, rather than letting a preview imply the
    # command can only ever do what was printed.
    note "if the disable flag cannot be written, execute also runs: systemctl stop vpn-pbr.service"
    if ! state_set disabled 1; then
        warn "could not persist the disable flag to $STATE (full or read-only /data?)."
        warn "Stopping the watchdog directly instead, so this clear cannot be undone."
        sysd stop vpn-pbr.service
        if [ "$DRYRUN" != 1 ] && command -v systemctl >/dev/null 2>&1 &&
           systemctl is-active --quiet vpn-pbr.service 2>/dev/null; then   # READ-ONLY PROBE
            warn "the watchdog is STILL RUNNING and the flag could not be written."
            warn "Removing the rules now would be undone within ${WATCH_INTERVAL}s, so"
            warn "this command is refusing rather than pretending. To recover:"
            warn "    df -h /data          # is it full?"
            warn "    mount | grep -w /data   # is it read-only?"
            warn "    systemctl stop vpn-pbr.service && vpn-pbr clear"
            return 1
        fi
        warn "watchdog stopped; proceeding with the clear."
    fi

    invalidate_snapshot
    # Deliberately NOT fatal here. purge_hooks only issues deletes, so acting on a
    # partial snapshot cannot make things worse — it just removes less. What must not
    # happen is claiming success afterwards, which the verification below handles.
    load_snapshot || warn "the firewall could not be read in full; this clear may be incomplete."
    clear_all
    state_set degraded 0
    state_set applied_mark ""

    # VERIFY EMPTINESS RATHER THAN ANNOUNCING IT. Every delete above ignores its own
    # exit status by design (deleting something already gone is not an error), which
    # means "we ran the deletes" and "the rules are gone" are different claims. This
    # command's whole purpose is the second one, so it is the one we check.
    verify_empty clear || return 1

    log "all vpn-pbr rules removed; watchdog will stay out of the way until 'apply' or 'use'"
}

# VERIFY EMPTINESS RATHER THAN ANNOUNCING IT — for every command that claims removal.
#
# This lived inside cmd_clear, and cmd_uninstall — which makes the same promise, and
# which README and deploy.sh both describe as undoing everything — had neither this
# check nor even a test of load_snapshot's result. The review reproduced it: with the
# firewall unreadable, uninstall deleted nothing, logged "watchdog removed and rules
# cleared", removed the unit, renamed the boot hook and exited 0 — leaving an orphaned
# guard chain ending in DROP, hooked into FORWARD, with nothing left that could ever
# repair or remove it. Shared code, so the next hardening cannot land in only one.
verify_empty() {                     # <command name for messages>
    [ "$DRYRUN" = 1 ] && return 0
    invalidate_snapshot
    # "I saw no rules" and "I could not look" are different answers, and only one of
    # them means the rules are gone. Conflating them is how an operator gets told the
    # escape hatch worked while an entire guard chain is still installed.
    if ! load_snapshot; then
        warn "cannot confirm the rules are gone: the firewall could not be read."
        # ALL FOUR TABLES, NOT JUST FILTER. `iptables -S` with no -t reads the filter
        # table only, and a normal apply puts 9 rules there but 11 in mangle and 1 in
        # nat. An operator handed the short command sees the guard, removes it,
        # concludes the tool is gone — and is still having every packet marked into a
        # routing table that may be blackholed, still with a MASQUERADE in POSTROUTING.
        warn "Check by hand:"
        warn "    for t in filter mangle nat; do iptables -t \$t -S | grep vpnpbr; done"
        warn "    ip6tables -S | grep vpnpbr"
        return 1
    fi
    local left=0 t n
    for t in mangle nat filter; do
        n=$(tagged_builtin_rules 4 "$t" | grep -c '[^[:space:]]'); left=$((left + n))
    done
    n=$(tagged_builtin_rules 6 filter | grep -c '[^[:space:]]'); left=$((left + n))
    [ "$left" = 0 ] && return 0
    warn "$left vpn-pbr rule(s) are STILL INSTALLED after $1."
    warn "The disable flag is set, so the watchdog will not fight you, but the"
    warn "rules are still in force. Inspect with: vpn-pbr status"
    return 1
}

# Healthy means exactly one thing: applying right now would change nothing.
#
# Defining it that way, rather than as a hand-picked list of probes, is what makes it
# impossible for a setting to be invisible to the health check. The previous version
# checked the NAT rule and two jumps, and the review reproduced three consequences:
# a deleted IPv6 guard reported HEALTHY forever; KILLSWITCH=0 and a widened
# BYPASS_NETS were ignored; and a rotated ISP prefix left the guard dropping LAN
# traffic while still reporting HEALTHY.
healthy() {
    [ -n "$VPN_IFACE" ] || return 1
    # THE SAME CHECK cmd_apply MAKES, FOR THE SAME REASON.
    #
    # cmd_apply refuses to BUILD a leak through a non-VPN interface. That guards the
    # future and does nothing about the past: a gateway that was already applied with
    # VPN_IFACE=eth8 — by an older version of this tool, or by hand-editing the config
    # and running the previous release — keeps a complete, self-consistent rule set
    # that NATs the traveller out of the home WAN. Every rule it intends to install is
    # installed, so a health check defined as "does the live firewall match the plan"
    # answers yes, and it answered yes for ever: `status` printed HEALTHY, the watchdog
    # never called cmd_apply, and the refusal that would have explained the problem was
    # therefore never reached. The one state the new guard was written to prevent was
    # the one state in which it could never speak.
    #
    # Health has to mean "this configuration is one we would agree to install today",
    # not merely "the firewall matches the config file".
    vpn_iface_sane "$VPN_IFACE" || return 1
    local s
    for s in $WGSRV; do iface_exists "$s" || return 1; done
    # Load the route and rule dumps in THIS shell before resolve_mark, for the same
    # reason cmd_list/cmd_apply/cmd_status do — see the long note above load_caches().
    # Without it, resolve_mark's two command substitutions each populate the cache in
    # a subshell that immediately exits, so the table and its mark came from two
    # separate `ip` execs. On the watchdog path, which runs thousands of times a day,
    # that is where a UniFi reprovision is most likely to land.
    load_caches
    resolve_mark "$VPN_IFACE" || return 1
    invalidate_snapshot; load_snapshot
    # EXPLAIN=0 for the same reason as in cmd_apply — an annotation would make the
    # gateway look permanently unhealthy and rebuild the firewall every poll.
    [ -z "$(DRYRUN=1 EXPLAIN=0 sync_all 2>/dev/null)" ]
}

# RECOVERY THAT NEEDS NO RULE CHANGES STILL HAS TO BE RECORDED.
#
# cmd_apply is the only thing that clears `degraded`, refreshes `applied_mark`, and
# re-arms the warn_changed keys — and cmd_watch only calls cmd_apply when healthy() is
# FALSE. Those two facts have a gap between them, and the operator's own gateway fell
# into it within minutes of the kill switch being tested:
#
#   1. the tunnel drops; cmd_apply records degraded=1, applied_mark="", and (with
#      KILLSWITCH=1) PRESERVES the existing marking rather than churning it;
#   2. the tunnel comes back. The preserved marking is exactly what would be built now,
#      so the dry-run plan is empty and healthy() is true;
#   3. therefore cmd_apply is never called again, and every one of those state keys
#      stays as the outage left it — for ever.
#
# The visible symptom is `status` printing "HEALTHY" directly above "degraded=1" and an
# empty mark, which is the self-contradiction round 5 went to some trouble to eliminate
# and which came straight back by a path that does not go through cmd_apply at all.
#
# The REAL damage is quieter and worse. `warned_unresolved` still holds the signature
# from the first outage, so when the SAME tunnel drops a SECOND time, warn_changed sees
# an unchanged signature and says nothing. Reproduced: second drop, zero log lines. The
# operator gets no explanation for an outage they are living through, because the tool
# remembers explaining a different one hours earlier.
#
# Worth recording why the tests missed it: the round-7 group that asserts "a fault that
# recurs after a healthy apply is reported again" drives cmd_apply DIRECTLY. The real
# watchdog reaches cmd_apply only through healthy(), and this whole defect lives in the
# gap that gate creates. A test that bypasses the gate cannot see it.
#
# Cheap by construction: state_set short-circuits when the value is unchanged, so a
# steady healthy gateway writes nothing to /data here, ever.
reconcile_healthy_state() {
    [ "$(state_num degraded)" = 0 ] && [ -n "$(state_get applied_mark)" ] && return 0
    state_set degraded 0
    state_set degraded_reason ""
    [ -n "$MARK" ] && [ -n "$MASK" ] && state_set applied_mark "$MARK/$MASK"
    [ -n "$TABLE" ] && state_set applied_table "$TABLE"
    [ -n "$VPN_IFACE" ] && state_set applied_iface "$VPN_IFACE"
    clear_warned
    log "recovered without needing any rule changes (the marking was preserved through"
    log "the outage, so the live rules were already correct when the tunnel returned)"
    return 0
}

# The watchdog is what turns a pile of manual commands into something that
# survives a reboot. It also covers two cases a boot-time-only script cannot:
# UniFi reloading its firewall (which drops our jumps), and the VPN tunnel
# reconnecting into a different routing table (which changes the mark).
cmd_watch() {
    if [ "$DRYRUN" = 1 ]; then
        note "watch: dry-run performs a single pass instead of looping forever"
        healthy || cmd_apply
        return 0
    fi
    log "watchdog starting (interval ${WATCH_INTERVAL}s, servers $WGSRV, target ${VPN_IFACE:-<unset>})"
    local badconf=0 fails=0 next_report=1 was_healthy=1 apply_rc=0
    while :; do
        # Re-read the config every pass. The watchdog runs for weeks, so a setting
        # edited on disk must take effect without the operator having to know that
        # the service also needs restarting — especially KILLSWITCH=0 and a widened
        # BYPASS_NETS, which are the documented ways to recover from being cut off.
        #
        # reload_config re-runs set_defaults first, so a DELETED line reverts to its
        # default exactly as it would in a fresh process. It also never exits: a bad
        # edit must not kill a service that Restart=always would then spin on.
        if reload_config; then
            [ "$badconf" = 1 ] && log "config parses again; settings reloaded from $CONF"
            badconf=0
        else
            [ "$badconf" = 0 ] && warn "config has a syntax error and was NOT reloaded; still using the last good settings"
            badconf=1
        fi

        invalidate_caches            # this loop lives for weeks; never trust a stale snapshot
        invalidate_snapshot

        if [ "$(state_num disabled)" = 1 ]; then
            # `vpn-pbr clear` was run. Stay out of the way rather than fighting the
            # operator, but keep the loop alive so `apply` re-engages us.
            sleep "$WATCH_INTERVAL" || sleep "$CONF_INTERVAL_FALLBACK"
            continue
        fi

        # NOTE: cmd_apply must never `die` from in here. `die` exits the process, and
        # with Restart=always plus StartLimitIntervalSec=0 that is an unbounded crash
        # loop in which nothing is watching and the guard is never repaired. The
        # subshell contains any such exit so the loop survives it.
        if ! healthy; then
            # Count TRANSITIONS into unhealthy, not attempts. In a persistently
            # unhealthy state (tunnel down, so resolve_mark keeps failing) this branch
            # runs every interval forever, and incrementing here meant a write to
            # /data every 30 seconds for the life of the gateway — flash wear for a
            # number whose documented meaning is "times UniFi or a reconnect wiped
            # us", which is a count of events, not of retries.
            [ "$was_healthy" = 1 ] && state_set reapplies "$(( $(state_num reapplies) + 1 ))"
            was_healthy=0
            # Tell cmd_apply it is us and not a human, so it honours the disable flag
            # `clear` sets. See the long note at the top of cmd_apply. The assignment
            # is a prefix on the subshell so it cannot leak into anything else.
            ( APPLY_FROM_WATCHDOG=1 cmd_apply ); apply_rc=$?
            if [ "$apply_rc" = 3 ]; then
                # `clear` landed inside this pass and cmd_apply stood down. Nothing was
                # applied and nothing failed, so touch neither the counters nor the log:
                # the next loop reads disabled=1 at the top and idles properly.
                :
            elif [ "$apply_rc" = 0 ]; then
                [ "$fails" -gt 0 ] && log "apply succeeded again after $fails failed attempt(s)"
                fails=0; next_report=1
            else
                # BACK OFF THE COMPLAINING, NOT THE REPAIRING.
                #
                # A tunnel that is down keeps resolve_mark failing, so this branch is
                # taken every interval forever. The old code logged four records and
                # rewrote four state keys per pass — a write to flash every 30
                # seconds for the life of the gateway, and a journal in which the one
                # interesting line is buried under thousands of identical ones. The
                # retry itself is cheap and stays at full rate, because that is what
                # repairs the gateway the moment the tunnel returns; only the
                # reporting backs off, at 1, 2, 4, 8 ... consecutive failures.
                fails=$((fails + 1))
                if [ "$fails" -ge "$next_report" ]; then
                    warn "apply incomplete ($fails consecutive); still retrying every ${WATCH_INTERVAL}s"
                    next_report=$((next_report * 2))
                fi
            fi
        else
            [ "$fails" -gt 0 ] && log "gateway healthy again after $fails failed attempt(s)"
            fails=0; next_report=1; was_healthy=1
            # healthy() ran in THIS shell, so its resolve_mark has already left MARK,
            # MASK and TABLE set — the values the reconcile records.
            reconcile_healthy_state
        fi
        # A failed sleep must not become a spin loop. validate_interval already
        # guarantees a sane number, so this is the second line of defence rather than
        # the first — but a spin here rewrites UniFi's firewall as fast as the CPU
        # allows, which is worth two lines of paranoia.
        sleep "$WATCH_INTERVAL" || sleep "$CONF_INTERVAL_FALLBACK"
    done
}

cmd_status() {
    invalidate_caches
    load_caches                  # populate in THIS shell — see the note in cmd_list
    # The once-per-process warning guards exist to keep the watchdog from flooding the
    # journal. `status` is the opposite situation: a human is reading, on purpose, and
    # a mismatch they have not seen before is the single most useful thing this command
    # can tell them. Reset the flags so every explanation is printed in full here.
    SNAP_WARNED=0 SNAP6_WARNED=0 MARK_NOMASK_WARNED=0
    # Name the file the settings actually came from. When $CONF has a syntax error
    # we fall back to $CONF.good, and labelling that output with $CONF told the
    # operator their edit was in effect when it was not — the single most misleading
    # thing this command could say, because the reason they are reading it is usually
    # that they just edited the config to get themselves out of trouble.
    if [ -n "$CONF_SOURCE" ] && [ "$CONF_SOURCE" != "$CONF" ]; then
        echo "=== configuration ($CONF_SOURCE) ==="
        echo "  WARNING: $CONF has a syntax error and was NOT loaded."
        echo "  These settings come from the last known-good copy. Your most recent"
        echo "  edit is not in effect. Fix $CONF and run: vpn-pbr apply"
    elif [ -z "$CONF_SOURCE" ]; then
        echo "=== configuration (built-in defaults; no $CONF) ==="
    else
        echo "=== configuration ($CONF_SOURCE) ==="
    fi
    local s
    # A `for` over an empty WGSRV prints NOTHING, so the line simply vanished and the
    # config block silently lost a field — the reader has to notice an absence to learn
    # the most important fact on the screen. State it instead.
    case "$WGSRV" in
        *[![:space:]]*)
            for s in $WGSRV; do
                printf '  inbound server    : %s (%s)\n' "$s" \
                    "$(iface_exists "$s" && (iface_up "$s" && echo UP || echo DOWN) || echo MISSING)"
            done ;;
        *)  printf '  inbound server    : <none configured — nothing will be protected>\n' ;;
    esac
    printf '  outbound VPN      : %s (%s)\n' "${VPN_IFACE:-<none>}" "$([ -n "$VPN_IFACE" ] && (iface_exists "$VPN_IFACE" && (iface_up "$VPN_IFACE" && echo UP || echo DOWN) || echo MISSING) || echo unset)"
    printf '  bypass networks   : %s\n' "$BYPASS_NETS"
    printf '  killswitch        : %s   block IPv6: %s   MSS clamp: %s\n' "$KILLSWITCH" "$BLOCK_IPV6" "$MSS_CLAMP"
    # Printed unconditionally rather than only when enabled. A setting that changes what
    # every packet carries, and that interacts with the kill switch, must be visible in
    # the one command an operator runs when something is wrong — including when its
    # value is the boring one, because "it is off" is exactly the fact they need.
    printf '  fail-closed bit   : %s   (UNIFI_FAILCLOSED_BIT: 1 also blackholes at the routing layer)\n' \
        "$UNIFI_FAILCLOSED_BIT"
    # A setting the tool REFUSED to honour is more important than any it accepted, and
    # the log cannot be relied on to carry it — the validators deliberately stop
    # repeating themselves, because they run on every watchdog pass. So `status` is the
    # place this is guaranteed to be visible.
    [ -n "$WATCH_INTERVAL_REJECTED" ] && \
        printf '  REJECTED SETTING  : WATCH_INTERVAL=%s is not usable; using %s\n' \
            "$WATCH_INTERVAL_REJECTED" "$WATCH_INTERVAL"
    [ -n "$BOOLS_REJECTED" ] && \
        printf '  REJECTED SETTING  : not 0/1, substituted a safe value:%s\n' "$BOOLS_REJECTED"
    [ -n "$CANDIDATE_RE_REJECTED" ] && \
        printf '  REJECTED SETTING  : CANDIDATE_RE=%s\n                      using the built-in pattern instead\n' \
            "$CANDIDATE_RE_REJECTED"

    echo "=== discovered routing policy ==="
    if [ -n "$VPN_IFACE" ] && resolve_mark "$VPN_IFACE"; then
        printf '  table %s, fwmark %s/%s\n' "$TABLE" "$MARK" "$MASK"
    else
        printf '  none — UniFi has no policy-routing entry for %s\n' "${VPN_IFACE:-<none>}"
    fi

    echo "=== installed state ==="
    # DO NOT PROMISE A REPAIR THAT CANNOT HAPPEN.
    #
    # `clear` and `uninstall` both set disabled=1, which makes the watchdog skip every
    # pass. Printing "the watchdog re-applies within 30s" in that state told the
    # operator — the one abroad with no internet, reading this over a phone tether —
    # to sit and wait for something that was never going to occur.
    local disabled; disabled=$(state_num disabled)
    if healthy; then
        echo "  HEALTHY — live rules match the intended configuration"
        # ...but "matches the intended configuration" is only reassuring if the intended
        # configuration is what the operator meant. A KILLSWITCH value that is neither 0
        # nor 1 used to mean "off" silently, and since the guard was then absent from the
        # DESIRED set as well as from the firewall, healthy() was satisfied and this line
        # printed over a gateway with no leak guard at all. validate_bools now resolves
        # such values fail-closed, so this is belt and braces. It is NOT free: it re-reads
        # the whole firewall (a second pair of *tables-save execs on this path, a third
        # counting the counters section below). That is affordable in `status`, which a
        # human runs occasionally — do not copy this probe onto the watchdog path, where
        # iptables-save carries no -w and fails outright during a UniFi firewall reload.
        invalidate_snapshot
        if [ "$KILLSWITCH" != 0 ] && load_snapshot && ! guard_installed; then
            echo "  ...but there is NO leak guard in FORWARD, although KILLSWITCH=$KILLSWITCH"
            echo "  asks for one. Run: vpn-pbr apply    (and tell me if it comes back)"
        fi
    elif [ "$disabled" = 1 ]; then
        echo "  NOT APPLIED — 'clear' or 'uninstall' disabled the watchdog, so nothing"
        echo "  will be re-applied automatically."
        # `clear` succeeds with no tunnel selected, and this branch is tested BEFORE the
        # no-watchdog branch, so naming `apply` here hands a fresh install a command that
        # dies with "no outbound VPN selected" — the same defect fixed one branch below,
        # missed here because the fix was applied where the report pointed rather than to
        # every branch that shares the assumption.
        if [ -z "$VPN_IFACE" ]; then
            echo "  No outbound VPN is selected yet, so re-engage by choosing one:"
            echo "    vpn-pbr list    then: vpn-pbr use <iface>"
        else
            echo "  Run 'vpn-pbr apply' to re-engage."
        fi
    elif command -v systemctl >/dev/null 2>&1 &&
         ! systemctl is-active --quiet vpn-pbr.service 2>/dev/null; then   # READ-ONLY PROBE
        # Do not promise a repair when nothing is running to perform it. On a fresh
        # install — files deployed, `install` not yet run — the watchdog does not exist,
        # so telling the operator to wait 30 seconds sends them to watch a clock.
        echo "  NOT HEALTHY — and the watchdog is NOT running, so nothing will repair"
        echo "  this on its own."
        # WHICH COMMAND TO NAME DEPENDS ON WHETHER A TUNNEL HAS BEEN CHOSEN, and this
        # branch is tested BEFORE the no-tunnel branch below, so it must answer for that
        # case itself. It used to say "run apply" unconditionally — and on the fresh
        # install it explicitly names, `apply` cannot succeed: with VPN_IFACE empty it
        # dies with "no outbound VPN selected". The first instruction the tool gives a
        # brand-new install was one that fails.
        if [ -z "$VPN_IFACE" ]; then
            echo "  No outbound VPN is selected yet, so start there:"
            echo "    vpn-pbr list        # see which tunnels exist and are usable"
            echo "    vpn-pbr use <iface> # choose one; this applies immediately"
            echo "    vpn-pbr install     # keep it maintained and surviving reboots"
        else
            echo "  Run 'vpn-pbr apply' now, and 'vpn-pbr install' to have it maintained"
            echo "  automatically and survive a reboot."
        fi
    elif [ -z "$VPN_IFACE" ]; then
        # THE THIRD WAY TO REACH A PROMISE THAT CANNOT BE KEPT. The two branches above
        # cover "disabled" and "no watchdog". They do not cover the most common state
        # of a fresh deployment: the watchdog IS running, and every single pass fails,
        # for ever, because no outbound tunnel has been chosen. deploy.sh seeds
        # VPN_IFACE empty on purpose (choosing the wrong one would black-hole the
        # operator's own remote access), so a reboot before the first `use` lands
        # exactly here — and the operator, abroad on a phone tether, was told to wait
        # thirty seconds for a repair that would never come, with the actual remedy
        # named nowhere in the output.
        echo "  NOT APPLIED — no outbound VPN is selected, so there is nothing to apply."
        echo "  The watchdog is running but every pass fails; it cannot choose for you."
        echo "  Run: vpn-pbr list    then: vpn-pbr use <iface>"
    elif [ "$(state_num degraded)" = 1 ]; then
        echo "  NOT HEALTHY — the watchdog is running, but its last apply FAILED, so it"
        echo "  is retrying rather than repairing."
        local why; why=$(state_get degraded_reason)
        [ -n "$why" ] && echo "  Reason recorded at the last apply: $why"
        echo "  Full detail is in the log:"
        echo "      journalctl -t vpn-pbr --no-pager | tail -40"
        # DO NOT ASSERT "FAILING CLOSED" WITHOUT LOOKING.
        #
        # This line used to say "Until it clears, traffic is failing closed" in every
        # degraded state, unconditionally. Two of those states are the exact opposite,
        # and one of them is where the recovery ladder deliberately sends a cut-off
        # traveller:
        #
        #   * KILLSWITCH=0 — the documented recovery from being locked out — installs
        #     no guard at all, by design. Traffic leaves by the home WAN in the clear.
        #   * A non-VPN VPN_IFACE makes cmd_apply refuse outright: nothing installed,
        #     nothing removed, traffic unprotected.
        #
        # Telling somebody abroad that they are failing closed when they are in fact
        # browsing from their home address is the worst single sentence this tool could
        # print: it is the one claim they cannot check for themselves, and they would
        # stop looking. So the guard is PROBED rather than assumed — hook_present reads
        # the live FORWARD chain, which is the only thing that actually settles it.
        # THREE OUTCOMES, NOT TWO — and the third is the one that was wrong.
        #
        # `load_snapshot` returning non-zero means "I could not read the firewall", which
        # this file insists elsewhere is not the same as "the firewall is empty" (see the
        # note above load_snapshot: acting on that difference is how a live chain gets
        # flushed). Folding it into the else-branch made `status` announce a WAN leak, in
        # the strongest words the tool owns, to an operator whose gateway was in fact
        # failing perfectly closed — and it did so precisely during a UniFi firewall
        # reload, which is the single most likely moment for someone to be running
        # `status` in the first place. Telling a frightened person the opposite of the
        # truth about whether their traffic is exposed is the worst output this tool can
        # produce, so the honest third answer is "I do not know, and here is how to find
        # out by hand".
        invalidate_snapshot
        if ! load_snapshot; then
            echo "  The firewall could not be read just now (UniFi may be reloading it),"
            echo "  so this command CANNOT say whether the leak guard is in force. Re-run"
            echo "  status in a few seconds, or check by hand:  iptables -S FORWARD"
        elif case "$WGSRV" in *[![:space:]]*) false ;; *) true ;; esac; then
            # NOTHING IS CONFIGURED, SO NEITHER VERDICT IS AVAILABLE — and this branch
            # exists because printing one anyway was a false alarm in the tool's
            # strongest words. guard_installed() must refuse to certify an empty
            # coverage set (it would otherwise be vacuously satisfied), but "I cannot
            # certify" is not "there is no guard", and the difference is the whole
            # lesson this file keeps relearning in both directions.
            local gi; gi=$(guarded_ifaces)
            # NO REPAIR IS COMING, whatever `degraded` happens to say. An empty WGSRV
            # is refused on every pass, so the watchdog can retry for ever and never
            # succeed; a stale degraded=0 (written by the last apply that DID work) let
            # the enclosing branch promise a repair within 30s. State the truth here,
            # after that promise, so the last word is the accurate one.
            echo "  The watchdog cannot repair this: it refuses every pass while WGSRV is empty."
            echo "  WGSRV is empty, so this command cannot say what SHOULD be guarded."
            # THREE OUTCOMES, because "no interface is being dropped" has two very
            # different causes and only one of them means the guard is absent. A guard
            # that is installed but DISPLACED (a foreign rule reached first) or FLUSHED
            # (its chain holds no DROP) protects nothing — but telling the operator "no
            # guard is installed" sends them to run `apply` when the actual problem is
            # that something else is winning the race in FORWARD, which is worth
            # different words and a different check.
            if [ -n "${gi// /}" ]; then
                echo "  What IS guarded, read from the live FORWARD chain: $gi"
                echo "  Those rules are still in force — the refusal above removed nothing,"
                echo "  so traffic on those interfaces is still failing CLOSED."
            elif [[ "$(snap_of 4 filter)" == *"-j ${FWD_CHAIN}_"* ]]; then
                echo "  A leak guard IS installed but it is NOT being reached: either a"
                echo "  foreign rule runs before it in FORWARD, or its chain holds no DROP."
                echo "  Traffic from your VPN clients is NOT protected — it leaves by the"
                echo "  normal WAN, in the clear. Check: iptables -t filter -S FORWARD"
            else
                echo "  And no guard is installed for any interface, so traffic from your"
                echo "  VPN clients leaves by the normal WAN, in the clear."
            fi
            # NAME A REMEDY THAT CAN ACTUALLY SUCCEED. `apply` refuses outright while
            # WGSRV is empty, so telling the operator to run it is a loop, not a fix —
            # the same defect round 7 removed from the no-watchdog branch.
            # One line, not two. A remedy split across a line break is a remedy a
            # reader can act on half of, and it is also the shape that let an earlier
            # round ship an assertion which passed against broken output because each
            # half matched separately.
            if [ "$KILLSWITCH" = 0 ]; then
                # `apply` with KILLSWITCH=0 installs NO guard, so "set WGSRV then apply"
                # would clear the refusal and still leave the traffic unprotected. A
                # remedy has to remove the exposure it was printed under.
                echo "  Fix: set WGSRV in $CONF (e.g. WGSRV=\"wgsrv1\") AND KILLSWITCH=1 (it is 0, so apply installs no guard), THEN run: vpn-pbr apply"
            else
                echo "  Fix: set WGSRV in $CONF (e.g. WGSRV=\"wgsrv1\"), THEN run: vpn-pbr apply"
            fi
        elif guard_installed; then
            echo "  The leak guard IS installed, so traffic is failing CLOSED (dropped)"
            echo "  rather than escaping to the WAN while this persists."
        else
            echo "  WARNING: the leak guard is NOT installed, so traffic from your VPN"
            echo "  clients is NOT protected right now — it leaves by the normal WAN, in"
            echo "  the clear, from your home address."
            # Only offer the KILLSWITCH remedy when it is actually the cause. Offering it
            # otherwise turns a wrong diagnosis into a wrong instruction.
            if [ "$KILLSWITCH" = 0 ]; then
                echo "  This is expected, because you set KILLSWITCH=0. Set it back to 1 in"
                echo "  $CONF to fail closed again."
            else
                echo "  Your config asks for KILLSWITCH=$KILLSWITCH, so this should NOT be"
                echo "  happening: the guard was refused or removed. Run: vpn-pbr apply"
            fi
        fi
    else
        # Same three-outcome treatment as the degraded branch above: "I could not read
        # the firewall" is not "the rules are missing", and this branch asserted the
        # second while the counters section three lines below correctly reported the
        # first. Two different answers to one question, on one screen.
        invalidate_snapshot
        if ! load_snapshot; then
            echo "  UNKNOWN — the firewall could not be read just now (UniFi may be"
            echo "  reloading it), so this command cannot tell whether the rules are in"
            echo "  place. Re-run in a few seconds, or check by hand: iptables -S FORWARD"
        else
            echo "  NOT HEALTHY — rules missing or stale (the watchdog re-applies within ${WATCH_INTERVAL}s)"
        fi
    fi
    printf '  last applied      : iface=%s mark=%s table=%s degraded=%s\n' \
        "$(state_get applied_iface)" "$(state_get applied_mark)" "$(state_get applied_table)" "$(state_get degraded)"
    printf '  applies / reapplies: %s / %s   (reapplies = times UniFi or a reconnect wiped us)\n' \
        "$(state_num applies)" "$(state_num reapplies)"

    echo "=== watchdog ==="
    if command -v systemctl >/dev/null 2>&1; then
        # Assigned on its own line rather than inline in the printf: the continuation
        # backslash that used to end this line was turned into an escaped SPACE by a
        # trailing comment, so bash ran the next line as a command and `status` printed
        # "unit MISSING — run: vpn-pbr install: command not found". Short lines that can
        # carry their own annotation are worth more than a compact printf.
        local svc unit
        # `systemctl is-active` WRITES the state to stdout and ALSO exits non-zero when
        # the unit is not active. The old `$(... || echo inactive)` therefore captured
        # both — "inactive\ninactive" — and printf rendered the status line across two
        # lines, broken in half, on precisely the fresh install this section is aimed at.
        # It also flattened every non-active state to the word "inactive", so a unit that
        # had CRASHED reported the same as one never started: "failed" is the single most
        # diagnostic word systemd can give here, and it was being thrown away.
        svc=$(systemctl is-active vpn-pbr.service 2>/dev/null)   # READ-ONLY PROBE
        [ -n "$svc" ] || svc=unknown
        unit=$([ -f "$SERVICE" ] && echo 'unit installed' || echo 'unit MISSING — run: vpn-pbr install')
        printf '  service           : %s (%s)\n' "$svc" "$unit"
        [ "$disabled" = 1 ] && echo "  DISABLED by 'clear'/'uninstall' — it is running but deliberately idle."
    fi

    # Counters are the usage/telemetry signal. Rising MARK counters prove traffic is
    # actually being steered (the hypothesis this whole thing rests on); a rising
    # DROP counter proves the leak guard is earning its place.
    echo "=== counters ==="
    # THE CHAINS ARE NAMED <base>_A / <base>_B, NEVER <base>.
    #
    # This section listed the base names, which the tool has not created since the
    # A/B slot design landed. iptables exits 1 with "No chain/target/match by that
    # name", so a perfectly healthy gateway printed "(no VPNPBR_PRE)" — and the
    # operator abroad, whose only remote diagnostic is this command, saw the tool
    # report its own chains missing and had no way to tell "steering works" from
    # "everything is being dropped". Resolve the live slot and list that.
    # TEST THE READ BEFORE REPORTING ABSENCE — the same distinction the degraded branch
    # above makes, missing three lines below it. iptables-save carries no -w and fails
    # outright while UniFi reloads its firewall; an empty snapshot then made live_slot
    # return nothing and this section announce "there is no IPv4 leak guard" about a
    # gateway whose guard was fully installed. That is the exact false claim the
    # degraded branch was hardened against, printed by its neighbour.
    invalidate_snapshot
    local ps fs f6 SNAP_UNREADABLE=0
    if ! load_snapshot; then
        echo "  (the firewall could not be read just now — UniFi may be reloading it;"
        echo "   counters unavailable, re-run status in a few seconds)"
        ps="" fs="" f6=""
        SNAP_UNREADABLE=1
    fi
    ps=$(live_slot 4 mangle "$PRE_CHAIN")
    fs=$(live_slot 4 filter "$FWD_CHAIN")
    f6=$(live_slot 6 filter "$FWD6_CHAIN")
    if [ -n "$ps" ]; then
        iptables -t mangle -n -L "${PRE_CHAIN}_$ps" -v --line-numbers 2>/dev/null | sed 's/^/  /'   # READ-ONLY PROBE
    else
        [ "${SNAP_UNREADABLE:-0}" = 1 ] || echo "  ($PRE_CHAIN not installed — nothing is being marked)"
    fi
    if [ -n "$fs" ]; then
        iptables -t filter -n -L "${FWD_CHAIN}_$fs" -v --line-numbers 2>/dev/null | sed 's/^/  /'   # READ-ONLY PROBE
    else
        [ "${SNAP_UNREADABLE:-0}" = 1 ] || echo "  ($FWD_CHAIN not installed — there is no IPv4 leak guard)"
    fi
    if [ -n "$f6" ]; then
        iptables -t filter -n -L "${FWD6_CHAIN}_$f6" -v --line-numbers 2>/dev/null | sed 's/^/  /'  # READ-ONLY PROBE
    elif [ "$BLOCK_IPV6" = 1 ] && ! ip6_tools_present; then
        echo "  (BLOCK_IPV6=1, but this gateway has no usable ip6tables, so no IPv6 guard"
        echo "   can be installed. If your tunnel ever hands out IPv6 it will not be guarded.)"
    elif [ "$BLOCK_IPV6" = 1 ] && have_ip6; then
        # have_ip6() means "there is usable IPv6 netfilter AND I could read it this
        # pass", which is the right gate. SNAP_UNREADABLE tracks the IPv4 read, so the
        # IPv6 line was claiming a missing guard on the strength of an unrelated
        # success — the same false-absence claim its IPv4 sibling was rewritten to stop
        # making, three lines above it.
        [ "${SNAP_UNREADABLE:-0}" = 1 ] || echo "  ($FWD6_CHAIN not installed — there is no IPv6 leak guard)"
    elif [ "$BLOCK_IPV6" = 1 ]; then
        # THE SILENT CELL. Tools present, so the "no usable ip6tables" arm does not fire;
        # have_ip6() false because the v6 table could not be READ this pass, so its arm
        # does not fire either. The result was HEALTHY with no IPv6 guard installed and
        # not one word about IPv6 anywhere on the screen — an operator asking for
        # BLOCK_IPV6=1 was told everything matched while nothing guarded IPv6 at all.
        # healthy() is satisfied because an unreadable v6 table drops the v6 guard out of
        # the DESIRED set too, so intent and reality agree on a configuration the
        # operator never asked for.
        echo "  (BLOCK_IPV6=1, but this gateway's IPv6 firewall could not be read, so no"
        echo "   IPv6 guard is installed and this command cannot say whether one is needed."
        echo "   Re-run in a few seconds; if it persists, check: ip6tables -t filter -S)"
    fi
    iptables -t nat -n -L POSTROUTING -v 2>/dev/null | grep -E "$TAG" | sed 's/^/  /'   # READ-ONLY PROBE

    # ASK THE KERNEL, DO NOT ASSUME. Everything above proves what we installed; none
    # of it proves the packet actually leaves by the tunnel, because that depends on
    # UniFi's ip rules, which we do not own and cannot fully validate. `ip route get`
    # with a mark answers the real question directly. It is read-only and reported
    # here rather than enforced in healthy(): making it a health gate on behaviour we
    # have never observed on the real device risks a permanent rebuild loop, which is
    # the exact failure class this review had to unwind.
    # TWO LOOKUPS, BECAUSE THE KERNEL DOES TWO DIFFERENT WALKS.
    #
    # `ip route get <dst> mark <m>` performs the OUTPUT-path lookup, for a packet the
    # gateway originates itself. The traffic this tool exists to steer is FORWARDED:
    # it arrives on wgsrv1 from the traveller's laptop, which is the INPUT-path walk,
    # and the two are not the same operation. Specifically, the input walk can match
    # `iif` selectors and the output walk cannot even see them — and this device's
    # captured `ip rule` output contains six `iif <iface> goto <prio>` rules
    # interleaved with the fwmark rules. If UniFi ever emitted `iif wgsrv1 goto ...`
    # (the same anti-loop shape it already emits for eth8, wgclt4, wgclt6 and the
    # rest), forwarded traffic would jump straight past our fwmark rule to the WAN
    # catch-all, and the output-path probe would still print a confident OK.
    #
    # So ask both, label which is which, and treat a disagreement as the finding it is.
    # The input form needs `from` as well — the kernel rejects `iif` on its own with
    # "Invalid argument" — and the source address only has to be plausible, because
    # what we are testing is the rule WALK, not that one specific host exists.
    echo "=== does the mark actually steer? (kernel's own answer) ==="
    # WHOSE QUESTION IS THIS PROBE ANSWERING?
    #
    # `ip route get ... mark X` asks "IF a packet carried this mark, where would it go?"
    # That is a fact about UniFi's routing policy, and it is true whether or not this
    # tool has installed anything. When our marking chain is absent nothing carries the
    # mark, so the honest reading is "this is what WOULD happen" — but the section
    # signed off with a bare "OK — a marked forwarded packet is routed out wgclt4",
    # printed directly beneath "(VPNPBR_PRE not installed — nothing is being marked)".
    #
    # Observed on the real gateway during the escape-hatch test: `clear` had removed
    # every rule, status correctly said NOT APPLIED and named the remedy, and then the
    # last line on the screen said OK. The last line is the one that is believed — the
    # same reason deploy.sh no longer prints "deployed" above "DEPLOY INCOMPLETE".
    # THREE OUTCOMES AGAIN — and the fact that this needed saying a fourth time, in the
    # very fix that was correcting a claim made from insufficient evidence, is the point.
    # "I could not read the firewall" is not "the chain is absent", and the note printed
    # here is the LAST thing on the screen, so getting it wrong is expensive.
    #
    # Reuses `ps` and SNAP_UNREADABLE from the counters section above rather than taking
    # a fourth snapshot: the earlier version's extra invalidate/load cost another four
    # iptables-save execs and another race window, to recompute something already in hand.
    if [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
        echo "  NOTE: the firewall could not be read, so this command cannot tell whether"
        echo "  anything is being marked. The answers below describe what WOULD happen to"
        echo "  a marked packet; whether your traffic carries the mark is unknown."
    elif [ -z "${ps:-}" ]; then
        echo "  NOTE: nothing is being marked right now (our marking chain is not"
        echo "  installed), so the answers below describe what WOULD happen to a marked"
        echo "  packet, not what is happening to your traffic."
    fi
    local marking_live=${ps:-}
    [ "${SNAP_UNREADABLE:-0}" = 1 ] && marking_live=""
    if [ -n "$VPN_IFACE" ] && [ -n "$MARK" ]; then
        local got fwd srv src
        got=$(ip -4 route get 1.1.1.1 mark "$MARK" 2>/dev/null | head -n1)   # READ-ONLY PROBE
        if [ -n "$got" ]; then
            printf '  locally-generated (output path): %s\n' "$got"
        else
            printf '  locally-generated (output path): (ip route get returned nothing)\n'
        fi

        srv=$(printf '%s' "$WGSRV" | awk '{print $1}')
        src=$(peer_address_on "$srv")
        if [ -n "$src" ]; then
            fwd=$(ip -4 route get 1.1.1.1 mark "$MARK" iif "$srv" from "$src" 2>/dev/null | head -n1)   # READ-ONLY PROBE
        fi
        if [ -n "${fwd:-}" ]; then
            printf '  forwarded from %s (input path): %s\n' "$srv" "$fwd"
        elif [ -z "$src" ]; then
            # "forwarded from <none>" reads like a fault in the probe. When there is no
            # inbound interface configured at all, the probe did not fail — there was
            # nothing to ask about, which is a different sentence.
            if [ -z "$srv" ]; then
                printf '  forwarded (input path): not tested — no inbound interface is\n'
                printf '  configured, so there is no traffic of this kind to ask about.\n'
                printf '  (the output-path answer above describes the gateway%s own traffic)\n' "'s"
                echo "  logs: journalctl -t vpn-pbr --no-pager | tail -40"
                return 0
            fi
            printf '  forwarded from %s (input path): could not be tested\n' "$srv"
            printf '  (needs an address on %s; the output-path answer alone cannot see\n' "$srv"
            printf "  UniFi's 'iif ... goto' rules, so treat the answer above as partial)\n"
        else
            # THE PROBE RAN AND THE KERNEL REFUSED, which is a completely different fact
            # from "I had no address to probe with" — and it is the fact that matters
            # most, because the ordinary way to get here is that the packet would be
            # BLACKHOLED: no rule matches, or UNIFI_FAILCLOSED_BIT sent it to
            # 251.blackhole, and `ip route get` answers EINVAL with empty stdout.
            # Reporting that as "needs an address on wgsrv1" sends the operator to
            # investigate their WireGuard server while the actual news is that their
            # traffic is being dropped — in exactly the fail-closed state this tool
            # works hardest to produce.
            #
            # WHAT THE REFUSAL MEANS DEPENDS ON WHETHER WE ARE MARKING ANYTHING, and
            # saying "DROPPED" unconditionally inverts the answer in the state where it
            # matters most. `ip route get ... mark $MARK` asks a HYPOTHETICAL question:
            # where WOULD a packet carrying this mark go? If our marking chain is not
            # installed — right after `clear`, on a fresh install, or between watchdog
            # passes after UniFi wiped our rules — then no packet of yours carries that
            # mark, so the refusal describes a packet that does not exist. Your real
            # traffic is unmarked, matches no fwmark rule, and falls through to UniFi's
            # catch-all: out the home WAN, in the clear. In every state where this
            # branch is reachable with marking absent the leak guard is absent too, so
            # announcing "failing closed" to a traveller who is in fact leaking is the
            # single worst sentence this tool can print.
            printf '  forwarded from %s (input path): NO ROUTE — the kernel refused the\n' "$srv"
            printf '  lookup for mark %s from %s. That is what a blackholed or unmatched\n' "$MARK" "$src"
            if [ -n "$marking_live" ]; then
                printf '  mark looks like: traffic is being DROPPED rather than steered.\n'
            elif [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
                printf '  mark looks like. Whether your traffic carries that mark could not be\n'
                printf '  determined (the firewall could not be read) — re-run in a few seconds.\n'
            else
                printf '  mark looks like — but nothing is marking, so no traffic of yours\n'
                printf '  carries it. Your traffic is UNMARKED.\n'
                # "in the clear" is a claim about the GUARD, so ask the guard. Unmarked
                # internet-bound traffic is dropped whenever a guard chain is reached.
                if traffic_fails_closed; then
                    printf '  The leak guard is still reached, so that traffic is DROPPED, not\n'
                    printf '  leaked — you are failing CLOSED with nothing being steered.\n'
                else
                    printf '  Nothing is dropping it either, so it is following the ordinary WAN\n'
                    printf '  route, in the clear. This is a leak, not a drop.\n'
                fi
            fi
        fi

        # THE FALLBACK IS ONLY LEGITIMATE WHEN THE FORWARDED PROBE COULD NOT RUN.
        #
        # `${fwd:-$got}` treated "the probe ran and the kernel REFUSED it" exactly like
        # "the probe never ran", so a refusal — which is what a blackholed or unmatched
        # mark looks like — fell back to the output-path answer and printed a green
        # "OK — a marked packet is routed out wgclt4" three lines after the branch above
        # had just said, correctly, that traffic is being DROPPED. Two flatly
        # contradictory verdicts on one screen, with the reassuring one last.
        #
        # A refusal is a real answer, and it must not be overwritten by the answer to a
        # different question.
        local verdict which="forwarded"
        if [ -n "${fwd:-}" ]; then
            verdict=$fwd
        elif [ -n "$src" ]; then
            # Same three-way split as the description above: the sign-off is the last
            # line on the screen and is therefore the one that gets believed.
            if [ -n "$marking_live" ]; then
                printf '  NOT OK — the forwarded lookup was REFUSED, so traffic arriving on %s\n' "$srv"
                printf '  is not being routed anywhere.\n'
            elif [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
                printf '  UNKNOWN — the forwarded lookup for our mark was REFUSED, but the\n'
                printf '  firewall could not be read, so whether your traffic carries that mark\n'
                printf '  is undetermined. Re-run in a few seconds.\n'
            else
                if traffic_fails_closed; then
                    printf '  NOT OK — nothing is marking, so traffic arriving on %s is UNMARKED;\n' "$srv"
                    printf '  the leak guard is DROPPING it rather than letting it out. Run `apply`.\n'
                else
                    printf '  NOT OK — nothing is marking, so traffic arriving on %s is UNMARKED\n' "$srv"
                    printf '  and is leaving by the ordinary WAN route, in the clear. Run `apply`.\n'
                fi
            fi
            printf "  (The output-path line above describes the gateway's OWN traffic and\n"
            printf '  does not speak for your VPN clients.)\n'
            echo "  logs: journalctl -t vpn-pbr --no-pager | tail -40"
            return 0
        else
            verdict=$got; which="locally-generated"
        fi
        if [ -z "$verdict" ]; then
            printf '  (no answer from the kernel for mark %s)\n' "$MARK"
        elif [ "$(route_dev "$verdict")" = "$VPN_IFACE" ]; then
            if [ -n "$marking_live" ]; then
                printf '  OK — a marked %s packet is routed out %s\n' "$which" "$VPN_IFACE"
            elif [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
                printf '  UniFi WOULD route a marked %s packet out %s. Whether your traffic\n' "$which" "$VPN_IFACE"
                printf '  is being marked could not be determined — re-run in a few seconds.\n'
            else
                printf '  UniFi WOULD route a marked %s packet out %s — but nothing is\n' "$which" "$VPN_IFACE"
                printf '  marking packets, so no traffic of yours is being steered.\n'
            fi
            if [ -n "${fwd:-}" ] && [ -n "$got" ] &&
               [ "$(route_dev "$got")" != "$VPN_IFACE" ]; then
                printf '  NOTE — the two paths DISAGREE: forwarded traffic goes out %s but\n' "$VPN_IFACE"
                printf '  traffic the gateway originates does not. That is usually fine (the\n'
                printf "  gateway's own traffic is not meant to be steered), but if you were\n"
                printf '  expecting it to be, this is why it is not.\n'
            fi
        else
            # "Marking is installed" is a claim about OUR firewall, not about the
            # kernel's answer, so it must be read from the firewall like every other
            # such claim. Asserting it unconditionally sent the operator hunting for a
            # UniFi routing fault caused by a rule this tool had not installed — and,
            # when the dump was unreadable, asserted it from a snapshot the same command
            # had just reported it could not read.
            if [ -n "$marking_live" ]; then
                # "THIS IS A LEAK" IS A CLAIM ABOUT THE GUARD, NOT ABOUT THE ROUTE,
                # and it must therefore be read from the guard. A mark that resolves to
                # the wrong egress is only a leak if nothing DROPS the packet on its way
                # out. With the leak guard installed, traffic leaving by any interface
                # other than VPN_IFACE — and not bound for a bypass network — hits the
                # DROP, so the outcome is fail-closed, not exposure.
                #
                # Observed on a real gateway, 2026-08-25, with MARK_OVERRIDE pinned and
                # the tunnel disabled: this branch printed "this is a leak" while the
                # counters eight lines above it showed the DROP going from 51 to 508
                # packets. Those were the very packets it called a leak. That is the
                # mirror image of the round-13 defect — there status denied a guard that
                # existed, here it denied the protection a guard was actively providing —
                # and both come from asserting an outcome instead of reading the firewall.
                #
                # The direction matters: this error is a false ALARM, and the obvious
                # reaction to being told you are leaking is to reach for KILLSWITCH=0,
                # which removes the DROP and creates the real leak the message wrongly
                # reported. A wrong warning that provokes a harmful remedy is worse than
                # no warning.
                printf '  MISMATCH — marked %s traffic is NOT routed out %s; UniFi is\n' "$which" "$VPN_IFACE"
                printf '  sending it somewhere else.\n'
                # THE GUARD LIVES IN FORWARD, SO IT ONLY SPEAKS FOR FORWARDED TRAFFIC.
                # When the forwarded probe could not run, `$which` is
                # "locally-generated" and this verdict describes the GATEWAY'S OWN
                # traffic, which takes the OUTPUT path and never traverses FORWARD. Both
                # "failing closed" and "this is a leak" were being printed about packets
                # the guard cannot see either way.
                if [ "$which" != forwarded ]; then
                    printf '  That is the gateway%s OWN traffic, which does not pass through\n' "'s"
                    printf '  FORWARD, so the leak guard neither drops nor protects it. It says\n'
                    printf '  nothing about your VPN clients — see the note above about probing\n'
                    printf '  the forwarded path.\n'
                # NOT `[ "$KILLSWITCH" = 0 ]`. That is the config's INTENT; the question
                # is what the FIREWALL does. A config reading KILLSWITCH=1 over a wiped
                # or displaced guard is exactly the state the guard exists for, and
                # deciding from the config called such a gateway protected. Round 14
                # fixed this branch by consulting guard_installed(), which still only
                # asks whether the jump is PRESENT — traffic_fails_closed() asks whether
                # it is REACHED and whether the chain drops.
                elif traffic_fails_closed; then
                    printf '  The leak guard is reached, so those packets are being DROPPED\n'
                    printf '  rather than escaping — you are failing CLOSED, not leaking. Your\n'
                    printf '  traffic is not reaching the internet at all until this is fixed.\n'
                    printf '  Check that %s is up and that UniFi still has a routing policy\n' "$VPN_IFACE"
                    printf '  for it (a pinned MARK_OVERRIDE that no longer matches does this).\n'
                elif [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
                    printf '  Whether the leak guard is stopping them could not be determined\n'
                    printf '  (the firewall could not be read) — re-run in a few seconds.\n'
                else
                    printf '  Nothing is stopping them: this IS a leak, in the clear, from your own address.\n'
                    if [ "$KILLSWITCH" = 0 ]; then
                        printf '  KILLSWITCH=0 in %s, so no guard is installed by design.\n' "$CONF"
                    else
                        printf '  Run: vpn-pbr apply\n'
                    fi
                fi
            elif [ "${SNAP_UNREADABLE:-0}" = 1 ]; then
                printf '  MISMATCH — UniFi would not route a marked %s packet out %s.\n' "$which" "$VPN_IFACE"
                printf '  Whether anything is marking could not be determined (the firewall\n'
                printf '  could not be read) — re-run in a few seconds.\n'
            else
                printf '  MISMATCH — UniFi would not route a marked %s packet out %s, and\n' "$which" "$VPN_IFACE"
                printf '  nothing is marking either. Your traffic is UNMARKED.\n'
                if traffic_fails_closed; then
                    printf '  The leak guard is still reached, so it is being DROPPED rather than\n'
                    printf '  leaked. Run `apply` to restore steering.\n'
                else
                    printf '  Nothing is dropping it, so it is following the ordinary WAN route,\n'
                    printf '  in the clear. Run `apply`.\n'
                fi
            fi
        fi
    else
        printf '  (no mark resolved, so there is nothing to test)\n'
    fi
    echo "  logs: journalctl -t vpn-pbr --no-pager | tail -40"
}

cmd_install() {
    if [ "$DRYRUN" = 1 ]; then
        note "would write $SERVICE (Type=simple, ExecStart=/data/vpn-pbr/vpn-pbr.sh watch, Restart=always)"
    else
        mkdir -p "$BASE"
        cat > "$SERVICE" <<'UNIT'
[Unit]
Description=vpn-pbr: route WireGuard server clients out through a UniFi VPN client
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/data/vpn-pbr/vpn-pbr.sh watch
Restart=always
RestartSec=5
# No ExecStop directive on purpose: stopping the watchdog must not tear down the
# leak guard. Explicit teardown is "vpn-pbr clear".

[Install]
WantedBy=multi-user.target
UNIT
    fi
    local rc=0
    sysd daemon-reload            || rc=1
    sysd enable vpn-pbr.service   || rc=1
    sysd restart vpn-pbr.service  || rc=1
    [ "$DRYRUN" = 1 ] && return 0

    # THE BOOT PATH IS THE ONE NOBODY IS WATCHING, so it is the one that must check.
    #
    # This function is what the boot hook runs. If systemd refuses — because it is
    # still coming up, because the unit failed to parse, because the restart raced
    # something — the old code logged "watchdog service installed and started" and
    # returned 0 regardless. The gateway then sat with no watchdog and no rules,
    # reporting success, until somebody happened to look. Verifying costs one probe.
    if [ "$rc" != 0 ]; then
        warn "systemd refused one of daemon-reload/enable/restart for vpn-pbr.service"
        warn "the watchdog is NOT running; the gateway has no leak guard"
        return 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
        local tries=0
        # A restart is asynchronous, so a single immediate probe would report a false
        # failure. Three tries over ~4s distinguishes "still starting" from "refused".
        while [ "$tries" -lt 3 ]; do
            systemctl is-active --quiet vpn-pbr.service 2>/dev/null && break   # READ-ONLY PROBE
            tries=$((tries + 1)); sleep 2
        done
        if [ "$tries" -ge 3 ]; then
            warn "vpn-pbr.service did not become active. Diagnose with:"
            warn "    systemctl status vpn-pbr.service ; journalctl -u vpn-pbr -n 50"
            return 1
        fi
    fi
    log "watchdog service installed and started"
}

# UNINSTALL HAS TO OUTLIVE A REBOOT, or it is not an uninstall.
#
# The old version removed the unit and the rules but left /data/on_boot.d/25-vpn-pbr.sh
# in place and `disabled` at 0. Everything in /etc is rebuilt from the firmware image
# at boot, but /data is not — so udm-boot ran the hook, the hook ran `install`, and
# the tool came back in full: unit, watchdog, rules, DROP and all. README and
# deploy.sh both said uninstall "undoes everything"; the next reboot said otherwise.
# The hook is RENAMED rather than deleted, because someone who uninstalls to test
# something should not have to reconstruct a file to get back.
cmd_uninstall() {
    take_lock || return 1
    sysd disable --now vpn-pbr.service
    if [ "$DRYRUN" = 1 ]; then note "would remove $SERVICE"; else rm -f "$SERVICE"; fi
    sysd daemon-reload

    # Set before clearing, for the same reason cmd_clear does: a watchdog that has
    # not yet noticed the service is stopping must not reinstate what we remove.
    state_set disabled 1

    invalidate_snapshot
    load_snapshot || warn "the firewall could not be read in full; this uninstall may be incomplete."
    clear_all
    local removed_ok=0; verify_empty uninstall || removed_ok=1

    if [ "$DRYRUN" = 1 ]; then
        note "would rename $HOOK to $HOOK.disabled so a reboot cannot resurrect the tool"
    elif [ -e "$HOOK" ]; then
        if mv -f "$HOOK" "$HOOK.disabled" 2>/dev/null; then
            log "boot hook renamed to $HOOK.disabled"
        else
            warn "could not rename $HOOK — a reboot WILL reinstall and restart vpn-pbr."
            warn "Remove it by hand: rm -f $HOOK"
        fi
    fi

    [ "$DRYRUN" = 1 ] && return 0
    if [ "$removed_ok" != 0 ]; then
        warn "the watchdog and its unit are gone and the boot hook is disabled, but the"
        warn "firewall rules above are STILL INSTALLED and nothing is left to remove or"
        warn "repair them. Remove them by hand before relying on this gateway — all four"
        warn "tables, because 'iptables -S' alone reads only filter and would hide the"
        warn "marking rules and the MASQUERADE:"
        warn "    for t in filter mangle nat; do iptables -t \$t -S | grep vpnpbr; done"
        warn "    ip6tables -S | grep vpnpbr"
        warn "Delete the '-A <builtin> ... --comment vpnpbr -j VPNPBR_*' jumps FIRST"
        warn "(mangle PREROUTING and OUTPUT, filter FORWARD, nat POSTROUTING), then"
        warn "'-F' and '-X' each VPNPBR_*_A/_B chain. The MASQUERADE rule is a bare"
        warn "POSTROUTING rule with no chain of ours to flush, so delete it explicitly."
        return 1
    fi
    log "watchdog removed and rules cleared"
    log "kept on purpose: $CONF (your settings), $STATE (counters), $HOOK.disabled"
    log "to remove every trace: rm -rf $BASE $HOOK.disabled"
}

# Reproduce the state a reboot leaves behind, without rebooting.
#
# Rebooting a gateway to test a boot script costs you every device on the network
# for a few minutes, and it is a slow edit-test loop. This performs the three things
# a reboot does that matter here, in the same order, then hands over to the real boot
# hook — so it exercises the actual chain (hook -> install -> watchdog -> apply)
# rather than a paraphrase of it.
#
# What it CANNOT reproduce, and you should know before trusting it: a real boot has
# UniFi rebuild its own firewall and re-create its routing tables from scratch, and
# nothing guarantees it picks the same table number and therefore the same mark. That
# is the one thing only a real reboot settles — which is why the mark is discovered
# on every apply instead of being remembered.
cmd_simulate_reboot() {
    take_lock || return 1
    # Load the snapshot HERE. clear_all reaches it only through command substitutions,
    # which are subshells, so IPT_WAIT_ARGS (set by detect_ipt_wait inside
    # load_snapshot) was discarded before the parent emitted anything — every command
    # this path issued silently lost its -w. Same subshell trap as the discovery
    # caches; the cure is the same, populate in the shell that will use it.
    invalidate_snapshot
    load_snapshot || warn "the firewall could not be read in full; this teardown may be incomplete."
    log "simulating a reboot — the gateway is NOT restarting and your network stays up"

    # 1. The watchdog and its unit go away, as they would if /etc were rebuilt from
    #    the firmware image. (Whether a plain reboot actually does that, or only a
    #    firmware upgrade does, is exactly what a real reboot would tell you. This
    #    simulates the harsher of the two, so passing it is the stronger result.)
    sysd disable --now vpn-pbr.service
    emit rm -f "$SERVICE"
    sysd daemon-reload

    # 2. The firewall loses our rules, as it does when UniFi rebuilds it at boot.
    #    Note clear_all, NOT cmd_clear: the state file must SURVIVE, because on a real
    #    reboot /data is untouched. The post-boot health check therefore meets a state
    #    file still claiming a mark is applied while the rules are gone — that exact
    #    mismatch is the condition worth exercising, and cmd_clear would erase it.
    clear_all

    # 3. udm-boot runs the hook, which reinstalls the unit and starts the watchdog.
    #
    # THE HOOK IS A CHILD PROCESS, AND DRY-RUN HAS TO REACH IT. DRYRUN is a plain
    # shell variable, so `emit "$HOOK"` in preview mode printed one bare path — and
    # in execute mode that path ran `vpn-pbr install` for real, writing the systemd
    # unit with `cat >` and issuing three systemctl mutations that appeared nowhere
    # in the preview. Worse, README §4 tells the operator a preview is a runnable
    # script: `--dry-run simulate-reboot > preview.sh` produced a file whose last
    # line tore the firewall down and genuinely installed the watchdog. Passing the
    # mode through the environment makes the child preview too, so the guarantee
    # holds across the process boundary instead of quietly stopping at it.
    if [ -x "$HOOK" ]; then
        if [ "$DRYRUN" = 1 ]; then
            # RUN the hook in preview mode rather than printing its path. Printing it
            # made the preview describe a teardown with no rebuild — and README tells
            # the operator a preview is a runnable script, so pasting it stripped the
            # gateway of every rule and never put anything back. Running it with the
            # mode propagated makes the child print ITS plan inline, so the preview
            # covers the whole boot chain and the pasteable script is complete.
            note "--- the boot hook runs $HOOK; its own plan follows ---"
            env "VPN_PBR_DRYRUN=1" "$HOOK" || true
            note "--- end of boot hook plan ---"
        else
            emit env "VPN_PBR_DRYRUN=$DRYRUN" "$HOOK"
        fi
    else
        warn "$HOOK is missing or not executable — udm-boot would find nothing to run"
        warn "running the install step directly instead, which is what the hook does"
        cmd_install
    fi
}

# NO BACKTICKS BELOW, AND NO $( ) EITHER, EXCEPT ONES YOU MEAN.
#
# This heredoc is UNQUOTED (<<EOF, not <<'EOF') because the last line interpolates
# $CONF and $STATE, which differ per install and are the whole point of printing them.
# An unquoted heredoc is a normal double-quoted context, so bash performs command
# substitution inside it — including the old-style backtick form.
#
# The help text used to document the --dry-run flag with the phrase
#
#     and `grep -v '^#'` recovers the bare command list.
#
# and those backticks were not decoration: bash RAN `grep -v '^#'`. With no file
# argument grep reads standard input, so `vpn-pbr --help` — and every unknown-flag
# error, which also calls usage() — printed the help text and then hung for ever
# waiting on a terminal that was never going to type anything. The operator sees a
# help command that stops halfway and needs Ctrl-C, on the box they are trying to
# repair. It survived every previous review because the test suite ran with stdin
# already at EOF, where grep returns instantly and the bug is invisible.
#
# Markdown habits are dangerous inside shell heredocs. Use quotes for inline code.
usage() {
    cat <<EOF
vpn-pbr — send inbound VPN-server traffic out through a UniFi VPN client

  vpn-pbr [-n|--dry-run] [-x|--explain] [-f|--force] <subcommand> [args]
  (flags may appear before or after the subcommand)

  list          show VPN client interfaces and whether they are usable
  use <iface>   select an outbound VPN, persist it, apply immediately
  apply         (re-)apply rules for the currently selected VPN
  clear         remove every rule this tool installs
  status        configuration, health, counters and where the logs are
  watch         run the watchdog in the foreground (systemd uses this)
  install       install + start the systemd watchdog
  uninstall     stop the watchdog and clear the rules

  simulate-reboot   reproduce post-reboot state and run the real boot hook, without
                    restarting the gateway. Removes the unit, drops the rules but
                    KEEPS /data (as a reboot would), then runs the boot hook.

  -f, --force    Rebuild the rules even if they already look correct. Without it,
                 apply inspects the live rules first and does nothing when they
                 already match, so a dry-run on a healthy gateway prints nothing.

  -x, --explain  Annotated preview: same commands, with '#' comments above each
                 block saying what it is for and which of them are new relative to
                 a hand-written rule set. Implies --dry-run. The comments are
                 ordinary '#' lines, so the output is still pipeable into a shell
                 and "grep -v '^#'" recovers the bare command list.

  -n, --dry-run  Print the exact commands that would run, changing nothing.
                 Only the commands go to stdout, so this is pipeable:
                     vpn-pbr --dry-run apply > preview.sh
                 The printed commands are guaranteed identical to what execute
                 runs — see the "DRY-RUN AND EXECUTE" comment in this script, and
                 the differential test in test/run-tests.sh that proves it.

Config: $CONF   State: $STATE   Logs: journalctl -t vpn-pbr
EOF
}

# ---- argument parsing ----------------------------------------------------------
#
# Flags are accepted ANYWHERE, not only before the subcommand. The original loop
# stopped at the first non-flag, and the review reproduced what that cost:
# `vpn-pbr apply --dry-run` and `vpn-pbr use wgclt6 --dry-run` silently executed for
# real — 49 live mutations from a command the operator believed was a preview. For a
# tool whose entire safety story is "look before you leap", a flag that is quietly
# ignored in the position people naturally type it is a trap, not a syntax rule.
# Unknown flags are now rejected rather than treated as a subcommand.
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        -n|--dry-run) DRYRUN=1; shift ;;
        -f|--force)   FORCE=1;  shift ;;
        # --explain implies --dry-run: an explanation of what WOULD happen is a
        # preview by definition, and printing prose into the journal during a real
        # apply would bury the one line that matters.
        -x|--explain) EXPLAIN=1; DRYRUN=1; shift ;;
        --)           shift; while [ $# -gt 0 ]; do ARGS+=("$1"); shift; done; break ;;
        -h|--help)    ARGS+=("--help"); shift ;;
        -*)           printf '[vpn-pbr] ERROR: unknown option: %s\n' "$1" >&2; usage >&2; exit 1 ;;
        *)            ARGS+=("$1"); shift ;;
    esac
done
set -- ${ARGS[@]+"${ARGS[@]}"}

# Root is required even for --dry-run: reading the live rule listing and the
# routing policy needs privilege, and a preview computed from a partial view of
# the system would be a preview of something other than what would happen.
[ "$(id -u)" = 0 ] || die "must run as root"

# Is anyone reading this output? Decided BEFORE load_config, because the config
# validators run inside it and are among the things that must stay quiet in the
# service loop and stay loud for a human. See UNATTENDED's definition.
[ "${1:-}" = watch ] && UNATTENDED=1

# Read the configuration now — after the flags are known, so that --dry-run is
# already in effect and load_config leaves no trace, and after every function it
# needs (warn, validate_interval, save_good_config) has been defined.
load_config

case "${1:-}" in
    list)      cmd_list ;;
    use)       shift; cmd_use "${1:-}" ;;
    apply)     cmd_apply ;;
    clear)     cmd_clear ;;
    status)    cmd_status ;;
    watch)     cmd_watch ;;
    install)   cmd_install ;;
    uninstall) cmd_uninstall ;;
    simulate-reboot) cmd_simulate_reboot ;;
    ""|-h|--help|help) usage ;;
    *)         usage; exit 1 ;;
esac
