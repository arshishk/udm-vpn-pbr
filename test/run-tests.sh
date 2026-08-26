#!/bin/bash
# vpn-pbr test suite (tier A) — runs anywhere, needs no root and no UniFi gateway.
#
# WHAT THIS PROVES, AND WHAT IT DOES NOT
# --------------------------------------
# The real vpn-pbr.sh is executed, but `ip`, `iptables`, `ip6tables`,
# `iptables-save`, `systemctl`, `logger` and `id` are replaced by stubs on PATH.
# The iptables stub keeps honest books: it records adds, honours deletes and
# flushes, and answers -C from what was actually added.
#
# So this suite proves the script's *decisions* are right:
#   - it discovers the correct firewall mark for a given tunnel
#   - it orders the LAN exemptions before the marking rule
#   - re-running it does not accumulate duplicate rules
#   - switching tunnels removes the previous tunnel's NAT rule
#   - a missing routing policy does not destroy a working configuration
#   - teardown leaves nothing behind
#
# It cannot prove packets actually reach NordVPN — that needs the gateway, and is
# what ON-DEVICE-TEST.md is for. Two bars, kept
# separate on purpose.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../data/vpn-pbr/vpn-pbr.sh"
PASS=0; FAIL=0
RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
[ -t 1 ] || { RED=""; GRN=""; YEL=""; RST=""; }

ok()   { printf '  %sPASS%s %s\n' "$GRN" "$RST" "$1"; PASS=$((PASS+1)); }
bad()  { printf '  %sFAIL%s %s\n' "$RED" "$RST" "$1"; FAIL=$((FAIL+1)); }
check(){ if [ "$1" = 0 ]; then ok "$2"; else bad "$2"; fi; }
group(){ printf '\n%s== %s%s\n' "$YEL" "$1" "$RST"; }

# REFUSE TO RUN ALONGSIDE A STRAY WATCHDOG.
#
# Two groups in this suite start a real `vpn-pbr watch` loop and kill it afterwards. If
# a run is interrupted (Ctrl-C, a killed mutation harness, a quota death) that kill never
# happens, and the watchdog keeps polling every 30 seconds against a $WORK directory
# teardown has already deleted.
#
# That is worse than a wasted process. Its stub directory is gone, so `iptables` no
# longer resolves to the stub on PATH — it resolves to the REAL /usr/sbin/iptables, and
# the orphan starts issuing genuine firewall commands on the developer's machine while
# also competing for CPU with whatever runs next. One such orphan was found alive 28
# minutes after the run that spawned it.
#
# Four single assertions, in four unrelated groups, each failed exactly once during a
# session when orphans were known to be present, and none of them reproduced across
# eight clean batch runs afterwards. That is a correlation with a plausible mechanism,
# not a proven cause — which is precisely why this refuses loudly instead of trying to
# be clever. A suite whose green runs cannot be trusted proves nothing, and an
# interfering process must never be allowed to look like a flaky test.
#
# Matched on the process NAME, not with `pgrep -f`: a -f pattern containing
# "vpn-pbr.sh watch" also matches this script's own command line, so the check would
# always fire.
# SCOPED, AND OVERRIDABLE. The first version matched ANY vpn-pbr watchdog anywhere on
# the host, which makes the suite unrunnable on a gateway that is legitimately running
# the production watchdog out of /data/vpn-pbr — the one machine where a maintainer most
# wants to run it. Test orphans never live there: they run out of a checkout or a temp
# copy. So exclude the production path, and provide an explicit escape hatch for the case
# where the orphan cannot be killed (the reviewer who hit exactly that could not clear it
# and had to patch their own copy to get a baseline at all).
if [ "${VPN_PBR_SKIP_ORPHAN_CHECK:-0}" != 1 ] &&
   ps -eo args | grep '[v]pn-pbr\.sh watch' | grep -qv '^/bin/bash /data/vpn-pbr/'; then
    echo "REFUSING TO RUN: a 'vpn-pbr.sh watch' process is already alive." >&2
    echo "It is almost certainly an orphan from an interrupted run. It polls every 30s," >&2
    echo "and because its stub directory is gone it now calls the REAL iptables." >&2
    echo >&2
    ps -eo pid,etime,args | grep '[v]pn-pbr\.sh watch' >&2
    echo >&2
    echo "Kill it BY PID (never 'pkill -f vpn-pbr.sh watch' — that pattern matches the" >&2
    echo "shell you type it in), then re-run:  kill <pid>" >&2
    echo >&2
    echo "If you cannot kill it, re-run with VPN_PBR_SKIP_ORPHAN_CHECK=1 and treat any" >&2
    echo "single scattered failure as suspect rather than real." >&2
    exit 2
fi

setup() {
    WORK=$(mktemp -d)
    export STUBSTATE="$WORK/stubstate"; mkdir -p "$STUBSTATE"
    export CALLS="$WORK/calls";         : > "$CALLS"
    export CALLS_Q="$WORK/calls_q";     : > "$CALLS_Q"
    export VPN_PBR_BASE="$WORK/base";   mkdir -p "$VPN_PBR_BASE"
    export VPN_PBR_SERVICE="$WORK/vpn-pbr.service"
    # Private copy of the stubs so each test is isolated and the repo stays clean.
    mkdir -p "$WORK/stubs"
    cp "$HERE"/stubs/* "$WORK/stubs/"
    ln -sf iptables      "$WORK/stubs/ip6tables"
    ln -sf iptables-save "$WORK/stubs/ip6tables-save"
    chmod +x "$WORK/stubs"/*
    export PATH="$WORK/stubs:$PATH"
    STDERR="$WORK/stderr"; : > "$STDERR"
}
teardown() { [ -n "${WORK:-}" ] && rm -rf "$WORK"; }

# CAUTION FOR ANYONE ADDING A GROUP.
# Some consecutive groups deliberately SHARE one setup, because a later group asserts
# on state a previous group produced (e.g. "switching tunnels" needs the rules that
# "rule ordering" applied). Those chains are not marked in any machine-checkable way,
# so inserting a group with its own setup/teardown in the MIDDLE of a chain silently
# destroys the state the rest of the chain depends on, and 14 unrelated assertions
# fail at once. That happened while adding the no-global-IPv6 group. Until this file
# is refactored to one setup per group, add new self-contained groups only where the
# following group calls setup itself.

run()  { "$SCRIPT" "$@" >>"$STDERR" 2>&1; }
runo() { "$SCRIPT" "$@" 2>>"$STDERR"; }
conf() { printf '%s\n' "$@" > "$VPN_PBR_BASE/config"; }

state_of() { sed -n "s/^$1=//p" "$VPN_PBR_BASE/state" 2>/dev/null | tail -n1; }
# `|| true` IS THE FIX FOR A FLAKE THAT MADE THIS WHOLE SUITE UNTRUSTWORTHY.
#
# Nearly every rule assertion is written `db <table> | grep -q '<rule>'` followed by
# `check $?`. Read that pipeline as the shell actually runs it:
#
#   1. `grep -q` is defined to stop at the FIRST match. It does not read the rest of
#      its input; it exits 0 the moment it has an answer.
#   2. When `grep` exits, the read end of the pipe is closed. `cat` is a separate
#      process, and a write to a pipe nobody is reading raises SIGPIPE, whose default
#      action kills the writer. A process killed by signal N reports status 128+N, so
#      `cat` reports 141 (128 + SIGPIPE's 13).
#   3. Line 22 sets `-o pipefail`, which redefines a pipeline's status as the
#      RIGHTMOST NON-ZERO status rather than the last command's. So the pipeline
#      reports 141 — even though `grep` matched and answered 0.
#   4. `check $?` sees 141, which is not 0, and prints FAIL.
#
# The result is an assertion that fails BECAUSE the rule it was looking for is
# present: finding the rule early is exactly what makes `grep` exit early, which is
# what kills `cat`. Whether it happens is a scheduling race between two processes, so
# it fires at random, in whichever group happens to lose the race. Measured here at
# ~0.5% per call; with 54 such assertions that is roughly one poisoned run in three,
# which matches what was observed — five different assertions in five unrelated
# groups, each failing once and passing on the next run.
#
# That cost real work before it was found. A surviving mutation was recorded as
# "caught" on the strength of one such phantom failure in an unrelated group, and had
# to be withdrawn and re-run; a green suite could not be told apart from a lucky one.
# A test harness that reports failure at random is worse than a missing test, because
# every genuine result it produces is now suspect too.
#
# `|| true` makes the reader absorb its own death: if `cat` is killed, the function
# still returns 0, `pipefail` sees nothing non-zero on the left, and the pipeline's
# status is `grep`'s answer — which is the only thing these assertions ever meant to
# test. It hides no real signal, because a missing or unreadable file yields empty
# output and the `grep` then fails on its own (both cases are asserted below).
#
# SCOPE, measured rather than assumed. Only these two functions needed it:
#   * `printf ... | grep -q` (used inside vpn-pbr.sh itself): 0 failures in 3000.
#     `printf` is a shell BUILTIN, so there is no separate process to kill and its
#     single small write completes before `grep` can act on it.
#   * `grep ... <<<"$out" | grep -q`: 0 in 3000, for the same reason — a here-string
#     is already materialised, so the left-hand `grep` finishes before the right one
#     exits.
#   * `cat <file> | grep -q`: 16 in 3000. An external process that must be forked and
#     executed is the one shape slow enough to still be writing when `grep` leaves.
# vpn-pbr.sh was audited for the same shape and has none: its only piped `cat` is
# already guarded with `|| printf ''`, and its `| head -n1` pipelines are inside
# command substitutions whose status nothing reads.
db()      { cat "$STUBSTATE/iptables_rules_$1" 2>/dev/null || true; }
db6()     { cat "$STUBSTATE/ip6tables_rules_$1" 2>/dev/null || true; }
# Chain names carry an A/B slot suffix (see the "WHY TWO SLOTS" note in vpn-pbr.sh),
# so assertions match a regex rather than a fixed string.
line_of() { grep -n -E -- "$1" "$CALLS" | head -n1 | cut -d: -f1; }

# ---------------------------------------------------------------------------
group "the harness itself: db() must not report its own SIGPIPE"
# See the long note above db(). Every rule assertion in this file depends on the
# property tested here, so it is tested FIRST: if it is broken, the several hundred
# assertions that follow are no longer trustworthy and their results should not be
# read as evidence of anything.
#
# WHY THE READER HERE IS `true` AND NOT `grep -q`.
#
# Reproducing the bug through `grep -q` is a RACE — about 1 call in 200 — so an
# assertion written that way would itself be flaky, which is precisely the disease
# and not the cure. `true` is a shell builtin that exits without ever reading the
# pipe, so the read end is already closed before `cat` performs its first write. The
# SIGPIPE is then certain rather than raced: measured 200/200 with the fix reverted
# and 0/200 with it in place, at every file size tried. A regression test for a race
# has to be built on the deterministic corner of that race, or it is not a test.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
db filter | true
check $? "a reader that exits early does not turn a successful read into a failure"
db6 filter | true
check $? "...and the same holds for the IPv6 table reader"
# The guard must not have been bought by swallowing real failures. Both of these
# would pass trivially if `|| true` had been written as `|| echo <something>`, or if
# the assertion had been relaxed to ignore grep's answer.
! db filter | grep -q 'NO_SUCH_RULE_EXISTS_ANYWHERE'
check $? "a rule that is genuinely absent still reports absent"
! db nosuchtable | grep -q 'VPNPBR'
check $? "an unreadable table still reports absent rather than passing vacuously"
teardown

# ---------------------------------------------------------------------------
group "discovery: which tunnels are usable, and with which mark"
setup
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q '178.wgclt4' && \
grep -E '^wgclt4 ' <<<"$out" | grep -q '0x6a0000/0x7e0000' && \
grep -E '^wgclt4 ' <<<"$out" | grep -q 'yes'
check $? "wgclt4 resolves to table 178.wgclt4, mark 0x6a0000/0x7e0000, usable"
grep -E '^wgclt6 ' <<<"$out" | grep -q '0x6c0000/0x7e0000'
check $? "wgclt6 resolves to its own distinct mark (marks are per-tunnel, not global)"
grep -E '^wgclt9 ' <<<"$out" | grep -q ' no '
check $? "wgclt9 reported unusable: tunnel exists but UniFi has no routing policy for it"
grep -qE '^wgsrv1 ' <<<"$out"; [ $? -ne 0 ]
check $? "the WireGuard *server* is not offered as an outbound choice"

# Regression test for a bug found only by looking at the real device: the OpenVPN
# client is named `tunovpnc2`, and a `^(...|tun)[0-9]+$` pattern silently excluded
# it, hiding a perfectly usable tunnel from `list`.
grep -E '^tunovpnc2 ' <<<"$out" | grep -q '001.tunovpnc2' && \
grep -E '^tunovpnc2 ' <<<"$out" | grep -q '0x40000/0x7e0000' && \
grep -E '^tunovpnc2 ' <<<"$out" | grep -q 'yes'
check $? "the OpenVPN client tunovpnc2 is listed and usable (real UniFi naming)"

# Belt and braces for the same class of bug: anything with a UniFi routing policy is
# reported even when its name matches no known pattern, so an unfamiliar naming
# scheme cannot make a tunnel invisible again.
grep -q 'Other interfaces that have a UniFi routing policy' <<<"$out" && \
grep -E '^eth8 ' <<<"$out" | grep -q '201.eth8'
check $? "interfaces with a policy but an unrecognised name are surfaced, not hidden"
grep -E '^eth8 ' <<<"$out" | grep -q 'not a VPN client'
check $? "...but clearly marked as not a VPN client (eth8 is the WAN — the leak path)"

# wgclt5 has a UniFi fwmark rule AND a routing table, but that table's only default
# is `blackhole default table 177.wgclt5` — what UniFi leaves behind when a client is
# down or its own kill switch is engaged. Marking traffic into a blackholed table
# would silently discard it, so discovery must not count a blackhole as a usable
# route. Note the parse hazard: that line begins with "blackhole", not "default".
grep -E '^wgclt5 ' <<<"$out" | grep -q ' no '
check $? "a client whose table holds only a blackhole default is reported unusable"
teardown

# ---------------------------------------------------------------------------
# `wgclt4` says nothing about which country you will appear to be in. Worse, the
# operator's own note "identify the tunnel by its 10.5.0.6 address" had gone stale:
# by the time we looked, 10.5.0.6 was a different interface than the one their
# commands used, because clients had been removed and re-added. So `list` must show
# something a human recognises.
group "human-readable tunnel names in list"
setup
out=$(runo list)
# The UI label and the endpoint's location answer different questions ("which one did
# I set up" vs "where will I appear to be"), and on this gateway three tunnels share
# a peer key and differ only by endpoint, so both are shown when both are known.
grep -E '^wgclt4 ' <<<"$out" | grep -q 'Nord US Seattle (us9876.nordvpn.com)'
check $? "UI label from the Network DB is combined with the endpoint's location"
grep -E '^wgclt6 ' <<<"$out" | grep -q 'Nord Brazil (br45.nordvpn.com)'
check $? "a second tunnel gets its own label and its own location"
grep -E '^wgclt8 ' <<<"$out" | grep -q 'Nord Spare (198.51.100.18:51820)'
check $? "an endpoint with no PTR record falls back to the raw address, not blank"

# wgclt7 is absent from `wg show all endpoints` and answers only the human-readable
# dump. `endpoints` was an assumption; the indented "endpoint:" form was observed.
grep -E '^wgclt7 ' <<<"$out" | grep -q 'Nord UK London (uk1234.nordvpn.com)'
check $? "endpoint is still found when only the human-readable wg output is available"

# tunovpnc2 is OpenVPN: no wireguard_interface in the DB and nothing in wg.
grep -E '^tunovpnc2 ' <<<"$out" | grep -qE ' -$'
check $? "OpenVPN degrades to '-' rather than failing or printing a stray label"

# wg prints the literal "(none)" for a peer that has never handshaked. Rendering that
# as though it were an address would be worse than showing nothing.
! grep -E '^wgclt5 ' <<<"$out" | grep -q '(none)'
check $? "a peer that has never handshaked does not render '(none)' as an endpoint"

# The interface name appears ONLY on the first line of each block in
# `wg show all endpoints`; wgsrv1's other four peers are continuation lines. A parser
# keyed on field 1 silently ignores them, and must not mis-attribute them either.
! grep -E '^wgclt' <<<"$out" | grep -q '192.0.2.9'
check $? "server peer endpoints are never mis-attributed to a client interface"

# One call each for all interfaces, not one per interface — the device has ~40.
# This assertion earned its keep: the caches were being populated inside command
# substitutions, which are subshells, so every interface silently re-ran the dump.
[ "$(grep -c '^wg show all endpoints$' "$CALLS")" = 1 ]
check $? "endpoints are read in a single wg call, cached like the routing snapshot"
[ "$(grep -c '^ip -4 -o route show table all$' "$CALLS")" = 1 ]
check $? "the routing table is likewise dumped once per list, not once per interface"
[ "$(grep -c '^ip rule show$' "$CALLS")" = 1 ]
check $? "and the rule list once, so a ~40-interface gateway costs three dumps total"
[ "$(grep -c '^mongo ' "$CALLS")" = 1 ]
check $? "the Network database is queried once, not once per interface"

# The database documents also contain x_wireguard_private_key. The query must never
# widen to a bare find().
grep '^mongo ' "$CALLS" | grep -q 'name:1,wireguard_interface:1'
check $? "the DB query projects only name and interface, never key material"
! grep '^mongo ' "$CALLS" | grep -q 'private_key'
check $? "...and never mentions a private key field at all"
teardown

# An explicit label must beat everything discovered — you typed it, you meant it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'LABEL_wgclt4="Seattle exit"'
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q 'Seattle exit'
check $? "LABEL_<iface> overrides both the UI label and the discovered location"
! grep -E '^wgclt4 ' <<<"$out" | grep -qE 'nordvpn.com|Nord US Seattle'
check $? "...and neither of the discovered names is also appended"
teardown

# Neither lookup may be mandatory: a slow resolver or a restarting controller must
# not make `list` hang or fail.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'RESOLVE_NAMES=0' 'USE_UNIFI_NAMES=0'
out=$(runo list)
! grep -E '^(wgclt|tunovpnc)' <<<"$out" | grep -qE 'nordvpn.com|Nord '
check $? "RESOLVE_NAMES=0 and USE_UNIFI_NAMES=0 disable both lookups"
! grep -qE '^(getent|mongo) ' "$CALLS"
check $? "...and issue no getent or mongo calls at all"
grep -E '^wgclt4 ' <<<"$out" | grep -q '0x6a0000/0x7e0000'
check $? "the useful columns still work with naming switched off"
teardown

# ---------------------------------------------------------------------------
group "rule ordering: LAN exemptions must be evaluated before the marking rule"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
mark_ln=$(line_of '-A VPNPBR_PRE_[AB] -j MARK --set-xmark 0x6a0000/0x7e0000')
worst=0
for n in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12; do
    l=$(line_of "-A VPNPBR_PRE_[AB] -d $n -j RETURN")
    [ -n "$l" ] || l=999999
    [ "$l" -gt "$worst" ] && worst=$l
done
[ -n "$mark_ln" ] && [ "$worst" -lt "$mark_ln" ]
check $? "all three RFC1918 RETURN rules precede the MARK rule (the bug in the manual command set)"

save_ln=$(line_of '-A VPNPBR_PRE_[AB] -j CONNMARK --save-mark')
[ -n "$save_ln" ] && [ "$mark_ln" -lt "$save_ln" ]
check $? "CONNMARK --save-mark comes after MARK, so it saves a mark that exists"

db mangle | grep -qE -- 'VPNPBR_PRE_[AB] -j CONNMARK --save-mark --nfmask 0x7e0000 --ctmask 0x7e0000'
check $? "save-mark is masked to UniFi's mark field, not the whole mark word"
db mangle | grep -qE -- 'VPNPBR_OUT_[AB] .*-j CONNMARK --restore-mark --nfmask 0x7e0000 --ctmask 0x7e0000'
check $? "restore-mark is masked too (an unmasked restore would clobber UniFi's own mark bits)"
# Masking bounds the damage to UniFi's policy field; it does not stop us writing a
# ZERO into that field on every locally-generated packet whose connection we never
# marked, which erases a routing decision UniFi made. Matching the connmark first
# means we only ever restore onto connections this tool actually stamped.
db mangle | grep -qE -- 'VPNPBR_OUT_[AB] -m connmark ! --mark 0x0/0x7e0000 -j CONNMARK --restore-mark'
check $? "restore-mark only fires on connections vpn-pbr itself marked, not on every packet"

# ---------------------------------------------------------------------------
group "NAT: masquerade onto the chosen tunnel, matched on the discovered mark"
db nat | grep -q -- 'POSTROUTING -o wgclt4 -m mark --mark 0x6a0000/0x7e0000 -m comment --comment vpnpbr -j MASQUERADE'
check $? "masquerade uses the discovered mark, not a hard-coded one"

# ---------------------------------------------------------------------------
group "leak guard (kill switch)"
last=$(db filter | grep -E '^VPNPBR_FWD_[AB] ' | tail -n1)
[[ "$last" == *"-j DROP"* ]]
check $? "DROP is the final rule in the guard chain"
ret_vpn=$(db filter | grep -nE '^VPNPBR_FWD_[AB] -o wgclt4 -j RETURN' | cut -d: -f1)
drop_ln=$(db filter | grep -nE '^VPNPBR_FWD_[AB] -j DROP' | cut -d: -f1)
[ -n "$ret_vpn" ] && [ -n "$drop_ln" ] && [ "$ret_vpn" -lt "$drop_ln" ]
check $? "traffic leaving via the tunnel RETURNs before reaching the DROP"
db filter | grep -qE '^VPNPBR_FWD_[AB] -d 192.168.0.0/16 -j RETURN'
check $? "LAN destinations are exempt from the guard (so it cannot lock you out of the gateway)"
db filter | grep -qE 'FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD_[AB]'
check $? "guard is hooked into FORWARD for the WireGuard server interface"
db6 filter | grep -qE 'FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD6_[AB]'
check $? "IPv6 from the tunnel goes through a guard chain (the marking rules are IPv4-only)"

# The IPv6 guard must NOT be a blanket drop. Losing IPv6 LAN access while travelling
# would be a self-inflicted outage, and unlike the IPv4 guard a blanket drop would
# cause it permanently, not just while the tunnel is down.
last6=$(db6 filter | grep -E '^VPNPBR_FWD6_[AB] ' | tail -n1)
[[ "$last6" == *"-j DROP"* ]]
check $? "IPv6 guard ends in DROP (so internet-bound IPv6 cannot leak)"
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d fc00::/7 -j RETURN' && \
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d fe80::/10 -j RETURN'
check $? "IPv6 guard exempts unique-local and link-local, so LAN access survives"
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d 2001:db8:abcd:1::/64 -j RETURN'
check $? "IPv6 guard exempts the LAN's delegated global prefix, discovered from the routing table"
! db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d (default|::/0)'
check $? "...and does not exempt the default route, which would defeat the guard"
ret6=$(db6 filter | grep -nE '^VPNPBR_FWD6_[AB] -d 2001:db8:abcd:1::/64' | cut -d: -f1)
drop6=$(db6 filter | grep -nE '^VPNPBR_FWD6_[AB] -j DROP' | cut -d: -f1)
[ -n "$ret6" ] && [ -n "$drop6" ] && [ "$ret6" -lt "$drop6" ]
check $? "LAN exemptions precede the IPv6 DROP"
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -o wgclt4 -j RETURN'
check $? "IPv6 that does leave via the VPN is allowed through"

# ---------------------------------------------------------------------------
group "idempotency: re-applying must not accumulate rules"
run apply
run apply
[ "$(db nat | grep -c MASQUERADE)" = 1 ]
check $? "exactly one MASQUERADE rule after three applies"
[ "$(db mangle | grep -cE 'PREROUTING -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_PRE_[AB]')" = 1 ]
check $? "exactly one mangle PREROUTING jump"
[ "$(db mangle | grep -cE 'OUTPUT -m comment --comment vpnpbr -j VPNPBR_OUT_[AB]')" = 1 ]
check $? "exactly one mangle OUTPUT jump"
[ "$(db filter | grep -cE 'FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD_[AB]')" = 1 ]
check $? "exactly one filter FORWARD jump"
[ "$(db mangle | grep -cE '^VPNPBR_PRE_[AB] -d ')" = 4 ]
check $? "exactly four exemption rules inside the private chain (3x RFC1918 + multicast)"
[ "$(db6 filter | grep -c 'FORWARD -i wgsrv1')" = 1 ]
check $? "exactly one IPv6 DROP rule"

# ---------------------------------------------------------------------------
group "switching tunnels: the previous tunnel's rules must go"
run use wgclt6
grep -q '^VPN_IFACE=wgclt6$' "$VPN_PBR_BASE/config"
check $? "config file records the new choice (this is what survives the reboot)"
db nat | grep -q -- 'POSTROUTING -o wgclt6 -m mark --mark 0x6c0000/0x7e0000'
check $? "new masquerade uses wgclt6's own mark, re-discovered rather than reused"
[ "$(db nat | grep -c MASQUERADE)" = 1 ] && ! db nat | grep -q 'wgclt4'
check $? "the wgclt4 masquerade rule is gone — no stale NAT onto the old tunnel"
grep -q -- '-D POSTROUTING -o wgclt4' "$CALLS"
check $? "removal happened by explicit delete of the tagged rule"
db filter | grep -qE '^VPNPBR_FWD_[AB] -o wgclt6 -j RETURN'
check $? "leak guard follows the new tunnel"
! db filter | grep -qE '^VPNPBR_FWD_[AB] -o wgclt4 -j RETURN'
check $? "leak guard no longer exempts the old tunnel"

# ---------------------------------------------------------------------------
group "fail-safe: a tunnel with no UniFi policy must not destroy a working setup"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt9'
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "apply reports failure rather than pretending to succeed"
db mangle | grep -qE -- 'VPNPBR_PRE_[AB] -j MARK --set-xmark 0x6c0000/0x7e0000'
check $? "the previously working marking rules are still installed (nothing was torn down)"
grep -q '^degraded=1$' "$VPN_PBR_BASE/state"
check $? "state records degraded=1, so status and logs tell the truth"
grep -q 'no UniFi routing policy found for wgclt9' "$STDERR"
check $? "the operator is told why, naming the interface"

# ---------------------------------------------------------------------------
# The operator's gateway has NO global IPv6 prefix today — `ip -6 route show table
# main` returns only fe80::/64 across ~40 interfaces. discover_local_nets6 therefore
# finds nothing, and the guard must still be well formed rather than degenerate.
group "IPv6 guard on a gateway with no global IPv6 (the real device today)"
setup
export STUB_IP6_NO_GLOBAL=1
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
check $? "apply succeeds when no global IPv6 prefix exists"
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d fc00::/7 -j RETURN'
check $? "the static IPv6 exemptions are still installed"
! db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -d 2001:'
check $? "no global prefix is exempted, because none exists to discover"
last6=$(db6 filter | grep -E '^VPNPBR_FWD6_[AB] ' | tail -n1)
[[ "$last6" == *"-j DROP"* ]]
check $? "the guard still terminates in DROP (not left open, not left empty)"
[ "$(db6 filter | grep -cE '^VPNPBR_FWD6_[AB] ')" -ge 5 ]
check $? "the guard chain is fully populated, not degenerate"
# Nothing to leak and nothing to lose in this state; the value of the test is that
# an empty discovery result must not produce a chain that drops everything or
# nothing. Both would be silent.
db6 filter | grep -qE '^VPNPBR_FWD6_[AB] -o wgclt4 -j RETURN'
check $? "IPv6 out via the VPN is still permitted"
unset STUB_IP6_NO_GLOBAL
teardown

# ---------------------------------------------------------------------------
group "mark override: escape hatch when discovery cannot work"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt9' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
run apply
check $? "apply succeeds for a tunnel with no policy when the mark is pinned"
db nat | grep -q -- 'POSTROUTING -o wgclt9 -m mark --mark 0x6a0000/0x7e0000'
check $? "the pinned mark is used verbatim"

# ---------------------------------------------------------------------------
# This is the group that PROVES the dry-run guarantee rather than asserting it.
# Both runs start from the same untouched state; the dry-run must emit exactly the
# command list the execute run actually issues, byte for byte.
group "dry-run and execute are provably identical"
setup
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt4' 'MSS_CLAMP=1'
VPN_PBR_DRYRUN=1 "$SCRIPT" apply > "$WORK/dry.txt" 2>>"$STDERR"
[ -s "$WORK/dry.txt" ]
check $? "dry-run produced a command list on stdout"

# Nothing may have happened. If any of these fail, dry-run is not a preview.
[ ! -s "$STUBSTATE/iptables_rules_mangle" ] && [ ! -s "$STUBSTATE/iptables_rules_nat" ] \
    && [ ! -s "$STUBSTATE/iptables_rules_filter" ] && [ ! -s "$CALLS_Q" ]
check $? "dry-run mutated no rules at all"
[ ! -f "$VPN_PBR_BASE/state" ]
check $? "dry-run wrote no state file"

"$SCRIPT" apply >>"$STDERR" 2>&1
# Compare COMMANDS, not annotations. note() lines are prefixed with '#' by design —
# that is what keeps the preview pipeable into a shell — and they describe effects
# that are not commands at all (writing the unit, the fallback in clear). emit() never
# produces a '#' line, so stripping them cannot hide a real divergence; leaving them in
# would instead force the code to choose between explaining itself and passing a test.
grep -v '^#' "$WORK/dry.txt" > "$WORK/dry.cmds"
diff -u "$WORK/dry.cmds" "$CALLS_Q" > "$WORK/diff.txt" 2>&1
check $? "the executed commands are byte-identical to the dry-run preview"
[ -s "$WORK/diff.txt" ] && sed 's/^/      /' "$WORK/diff.txt"

# The same must hold for teardown, which is the path whose command list is derived
# from the live rules rather than from configuration alone.
: > "$CALLS_Q"
VPN_PBR_DRYRUN=1 "$SCRIPT" clear > "$WORK/dry2.txt" 2>>"$STDERR"
[ ! -s "$CALLS_Q" ]
check $? "dry-run clear removed nothing"
grep -q -- '-D PREROUTING -i wgsrv1' "$WORK/dry2.txt"
check $? "dry-run clear reflects the rules actually present (it read the live state)"
"$SCRIPT" clear >>"$STDERR" 2>&1
grep -v '^#' "$WORK/dry2.txt" > "$WORK/dry2.cmds"
diff -u "$WORK/dry2.cmds" "$CALLS_Q" > "$WORK/diff2.txt" 2>&1
check $? "clear: executed commands identical to the preview"
[ -s "$WORK/diff2.txt" ] && sed 's/^/      /' "$WORK/diff2.txt"
# And the annotation itself must be present, since it is the only way the preview can
# mention an effect it cannot demonstrate.
grep -q '^#.*systemctl stop vpn-pbr.service' "$WORK/dry2.txt"
check $? "...and the preview annotates the fallback it cannot itself exercise"

# A structural check, not a behavioural one: the guarantee rests on every mutating
# command going through emit(). A future edit that calls iptables directly would
# break the guarantee silently, so the suite greps for it.
# A DENYLIST, NOT AN ALLOWLIST OF VERBS.
#
# The previous version only objected to lines carrying -A/-I/-D/-N/-F/-X (and four
# systemctl verbs). That let a whole class through: `systemctl stop` and `systemctl
# start` are mutations and matched none of the four, so they would have passed all
# 130 assertions while silently breaking the dry-run guarantee for `install`. The
# rule is now the one the guarantee actually needs — NOTHING calls these binaries
# except ipt()/ipt6()/sysd() — with genuine read-only probes exempted only when they
# say so out loud, in the source, on the line. That way adding a probe is a
# deliberate act that a reviewer sees, rather than something a regex happens to miss.
viol=$(grep -nE '(^|[^-[:alnum:]_])(ip6?tables|systemctl)[[:space:]]' "$SCRIPT" \
        | grep -vE '^[0-9]+:[[:space:]]*#' \
        | grep -vE 'command -v' \
        | grep -vE 'READ-ONLY PROBE' \
        | grep -vE '(^|[^[:alnum:]_])emit[[:space:]]' \
        | grep -vE '^[0-9]+:[[:space:]]*(warn|log|die|note|printf|echo)[[:space:]]' || true)
[ -z "$viol" ]
check $? "nothing calls iptables/ip6tables/systemctl except emit(), bar annotated read-only probes"
[ -n "$viol" ] && printf '      %s\n' "$viol"
# And every exemption must really be read-only. An ALLOWLIST of read-only forms, not
# a denylist of mutating ones: the denylist version listed six mutating verbs, so
# `systemctl stop` — which is in none of them — passed both checks the moment someone
# annotated it. Naming what IS permitted cannot be outflanked by a verb nobody
# thought of, which is the whole failure mode being guarded against.
viol=$(grep -nE 'READ-ONLY PROBE' "$SCRIPT" \
        | grep -E '(^|[^-[:alnum:]_])(ip6?tables|systemctl)[[:space:]]' \
        | grep -vE '(ip6?tables[^|]*[[:space:]]-(L|S|C)[[:space:]])' \
        | grep -vE 'systemctl[[:space:]]+(is-active|is-enabled|is-failed|show|status|cat)([[:space:]]|$)' || true)
[ -z "$viol" ]
check $? "...and every read-only probe uses a known read-only form (allowlist, not denylist)"
[ -n "$viol" ] && printf '      %s\n' "$viol"
teardown

# ---------------------------------------------------------------------------
group "it inspects live state before proposing changes"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS_Q"
out=$(VPN_PBR_DRYRUN=1 "$SCRIPT" apply 2>>"$STDERR")
[ -z "$(grep -v '^#' <<<"$out")" ]
check $? "dry-run on an already-correct gateway proposes no commands"
grep -q 'already correct' <<<"$out"
check $? "...and says so, naming the tunnel and mark"
run apply
[ ! -s "$CALLS_Q" ]
check $? "execute on an already-correct gateway issues no commands either"
out=$(VPN_PBR_DRYRUN=1 "$SCRIPT" --force apply 2>>"$STDERR")
grep -qE -- '-A VPNPBR_PRE_[AB] -j MARK' <<<"$out"
check $? "--force rebuilds regardless, for when a chain may have been tampered with"
teardown

# ---------------------------------------------------------------------------
group "multiple inbound servers (WireGuard + Teleport)"
setup
# The quotes matter: the config file is sourced as shell, so an unquoted
# `WGSRV=wgsrv1 tlprt0` would be parsed as "run the command tlprt0 with WGSRV set
# for it alone", silently leaving WGSRV at its single-interface default. This test
# uses the quoted form that config.example documents.
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt4'
run apply
check $? "apply succeeds with two inbound server interfaces"
[ "$(db mangle | grep -cE 'PREROUTING -i wgsrv1 .*-j VPNPBR_PRE_[AB]')" = 1 ] && \
[ "$(db mangle | grep -cE 'PREROUTING -i tlprt0 .*-j VPNPBR_PRE_[AB]')" = 1 ]
check $? "both servers are hooked into the marking chain, once each"
[ "$(db filter | grep -cE 'FORWARD -i tlprt0 .*-j VPNPBR_FWD_[AB]')" = 1 ]
check $? "the leak guard covers the Teleport interface too"
# 4 bypass RETURNs + MARK + CONNMARK save + the convergence marker = 7.
[ "$(db mangle | grep -cE '^VPNPBR_PRE_[AB] ')" = 7 ]
check $? "the marking chain itself is shared, not duplicated per server"
run apply
[ "$(db mangle | grep -cE 'PREROUTING -i tlprt0 .*-j VPNPBR_PRE_[AB]')" = 1 ]
check $? "still idempotent with multiple servers"
run clear
residue=0; db mangle | grep -qE 'vpnpbr|VPNPBR_' && residue=1
[ "$residue" = 0 ]
check $? "clear removes the hooks for every server interface"
teardown

# ---------------------------------------------------------------------------
group "simulate-reboot: reproduce post-reboot state without restarting"
setup
# A stand-in for the real boot hook, so we can assert whether it was invoked
# without it going on to reinstall everything and obscure the intermediate state.
export VPN_PBR_HOOK="$WORK/hook.sh"
# The stand-in hook HONOURS VPN_PBR_DRYRUN, exactly as the shipped one does. A stub
# that mutated nothing regardless of mode made the "dry-run performed nothing"
# assertion pass for the wrong reason, and hid the fact that dry-run was printing the
# hook's PATH instead of previewing what the hook does — so the preview described a
# teardown with no rebuild, and pasting it stripped the gateway.
printf '#!/bin/sh\nif [ "${VPN_PBR_DRYRUN:-0}" = 1 ]; then echo "# hook: would run vpn-pbr install"; exit 0; fi\necho ran >> "%s"\n' "$WORK/hook_ran" > "$VPN_PBR_HOOK"
chmod +x "$VPN_PBR_HOOK"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run install
[ -f "$VPN_PBR_SERVICE" ] && grep -q '^applied_mark=0x6a0000/0x7e0000$' "$VPN_PBR_BASE/state"
check $? "precondition: rules applied, unit installed, state recorded"

# Dry-run first: it must describe the simulation without performing any of it.
: > "$CALLS_Q"
out=$(VPN_PBR_DRYRUN=1 "$SCRIPT" simulate-reboot 2>>"$STDERR")
[ ! -s "$CALLS_Q" ] && [ -f "$VPN_PBR_SERVICE" ] && [ ! -f "$WORK/hook_ran" ]
check $? "dry-run simulate-reboot removed nothing, kept the unit, did not run the hook"
grep -q -- "rm -f" <<<"$out" && grep -q -- '-D PREROUTING -i wgsrv1' <<<"$out"
check $? "...but does print the unit removal and the rule deletions"
# The preview must cover the REBUILD too, not just the teardown. README tells the
# operator a preview is a runnable script; one that only tears down is a trap.
grep -q 'hook: would run vpn-pbr install' <<<"$out"
check $? "...and the boot hook's OWN plan, so the preview covers the whole boot chain"

"$SCRIPT" simulate-reboot >>"$STDERR" 2>&1
[ ! -f "$VPN_PBR_SERVICE" ]
check $? "the systemd unit is gone, as after /etc is rebuilt"
residue=0; db mangle | grep -qE 'vpnpbr|VPNPBR_' && residue=1
db nat | grep -q 'vpnpbr' && residue=1
[ "$residue" = 0 ]
check $? "the firewall rules are gone, as after UniFi rebuilds its firewall"
grep -q '^applied_mark=0x6a0000/0x7e0000$' "$VPN_PBR_BASE/state"
check $? "the state file SURVIVED — /data persists across a reboot, and this must too"
grep -q '^VPN_IFACE=wgclt4$' "$VPN_PBR_BASE/config"
check $? "the chosen tunnel survived, which is what makes re-apply automatic"
[ -f "$WORK/hook_ran" ]
check $? "the real boot hook was invoked, exercising the chain udm-boot would run"

# This is the condition a real reboot creates and nothing else does: state claims a
# mark is applied while the rules are absent. The health check must call that
# unhealthy, or the watchdog would sit there believing all was well.
! healthy_out=$("$SCRIPT" status 2>/dev/null) || true
grep -q 'NOT HEALTHY' <<<"$healthy_out"
check $? "post-reboot state reads as NOT HEALTHY, so the watchdog will re-apply"
teardown
unset VPN_PBR_HOOK

# ---------------------------------------------------------------------------
# Regression tests for the adversarial review's findings. Each of these reproduced
# against the code before the fix, so each would fail again if the fix regressed.
group "review regressions: no leak window during a rebuild (F1)"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
# Which slot is live BEFORE the rebuild — captured here, because after the rebuild it
# names the new slot and the assertions below would be testing the wrong chain.
live_fwd=$(db filter | awk '$1 == "FORWARD" && /-j VPNPBR_FWD_/ { for (i=1;i<=NF;i++) if ($i=="-j") { print $(i+1); exit } }')
live_pre=$(db mangle | awk '$1 == "PREROUTING" && /-j VPNPBR_PRE_/ { for (i=1;i<=NF;i++) if ($i=="-j") { print $(i+1); exit } }')
: > "$CALLS_Q"
run --force apply
# The old code deleted the guard jump at mutation 4 and restored it at 35, and the
# marking jump at 1 and restored it at 47 — a window of tens of privileged netfilter
# transactions in which traffic was neither marked nor guarded and left via the WAN.
# The assertion names the slot that was LIVE when the rebuild started, rather than any
# slot at all. A rebuild now deliberately issues a -D against the chain it is ABOUT to
# build into, to guarantee nothing references a chain before build_chain flushes it —
# that delete is a no-op in the ordinary case and is never against the live chain. An
# assertion that objected to any -D preceding any -I would fail on that safe delete
# while still passing if the LIVE jump were removed first, i.e. it would be both a
# false alarm and a blind spot.
del=$(grep -n -- "-D FORWARD -i wgsrv1 .*-j ${live_fwd}\$" "$CALLS_Q" | head -1 | cut -d: -f1)
add=$(grep -n -- '-I FORWARD 1 -i wgsrv1' "$CALLS_Q" | head -1 | cut -d: -f1)
[ -n "$add" ] && { [ -z "$del" ] || [ "$add" -lt "$del" ]; }
check $? "the LIVE guard jump is removed only after its replacement is installed"
del=$(grep -n -- "-D PREROUTING -i wgsrv1 .*-j ${live_pre}\$" "$CALLS_Q" | head -1 | cut -d: -f1)
add=$(grep -n -- '-I PREROUTING 1 -i wgsrv1' "$CALLS_Q" | head -1 | cut -d: -f1)
[ -n "$add" ] && { [ -z "$del" ] || [ "$add" -lt "$del" ]; }
check $? "the LIVE marking jump is removed only after its replacement is installed"
# And the defensive delete must never name the live chain.
! grep -q -- "-D FORWARD -i wgsrv1 .*-j ${live_fwd}\$" <(head -n "${add:-1}" "$CALLS_Q")
check $? "...and the pre-build defensive unhook never targets the live chain"
# The invariant, checked against the ORDER of the mutation log: for every chain that
# gets flushed, every deletion of a jump into that chain must appear EARLIER. A flush
# that precedes its unhook is a chain being emptied while traffic still traverses it —
# the shape of LEAK 2.
viol=$(awk '
    { line[NR] = $0 }
    /-F VPNPBR_/ {
        for (i = 1; i <= NF; i++) if ($i == "-F") ch = $(i+1)
        flush[ch] = (ch in flush) ? flush[ch] : NR
    }
    END {
        for (c in flush)
            for (n = flush[c] + 1; n <= NR; n++)
                if (line[n] ~ ("-D .*-j " c "$")) { print c " flushed at " flush[c] " but unhooked at " n; break }
    }' "$CALLS_Q")
[ -z "$viol" ]
check $? "no chain is flushed before the jumps into it are removed"
[ -n "$viol" ] && printf '      %s\n' "$viol"
teardown

group "review regressions: an unchanged configuration costs zero mutations (F2)"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS_Q"
run apply
[ ! -s "$CALLS_Q" ]
check $? "a second apply on a correct gateway issues no commands at all"
# The degraded path is the one that mattered: the watchdog re-enters it every
# WATCH_INTERVAL forever, and the old code flushed the live guard each time.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt5'
run apply
: > "$CALLS_Q"
run apply
[ ! -s "$CALLS_Q" ]
check $? "a repeated apply in the DEGRADED state also issues no commands"
db filter | grep -qE '^VPNPBR_FWD_[AB] -j DROP'
check $? "...and the guard is still intact afterwards"
teardown

group "review regressions: health covers every setting (F3, F8, F12)"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
ip6tables -t filter -D FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD6_A 2>/dev/null
st=$("$SCRIPT" status 2>/dev/null); grep -q 'NOT HEALTHY' <<<"$st"
check $? "losing only the IPv6 guard is reported NOT HEALTHY, not HEALTHY"
run apply
db6 filter | grep -q 'FORWARD -i wgsrv1'
check $? "...and the next apply restores it"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
st=$("$SCRIPT" status 2>/dev/null); grep -q 'NOT HEALTHY' <<<"$st"
check $? "KILLSWITCH=0 makes the live rules NOT HEALTHY (the setting is not ignored)"
run apply
! db filter | grep -qE '^VPNPBR_FWD_[AB] -j DROP'
check $? "...and apply actually removes the guard, as the documented recovery expects"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BYPASS_NETS="192.168.0.0/16 172.31.0.0/16"'
run apply
db mangle | grep -q -- 'VPNPBR_PRE_[AB] -d 172.31.0.0/16 -j RETURN'
check $? "a widened BYPASS_NETS reaches the marking chain"
teardown

group "review regressions: fail closed on impossible configurations (F4, F10)"
# WHAT "FAIL CLOSED" MEANS HERE CHANGED IN ROUND 5, AND THE CHANGE IS THE POINT.
#
# The original rule was "a server interface that does not exist means refuse the whole
# apply", and this group asserted that nothing was installed. Round 5 reproduced why
# that was fail-closed in intent and fail-OPEN in effect: refusing installs no guard
# either, so at every boot — where udm-boot runs before UniFi has built the WireGuard
# server interfaces — the gateway forwarded the traveller's traffic out of the home WAN
# unmarked and unguarded for up to a whole watchdog interval, once per reboot. With two
# servers configured (the advertised "wgsrv1 tlprt0") and one of them turned off, it
# was permanent.
#
# So the rules now go in regardless: netfilter matches an interface by NAME, so a rule
# for a device that does not exist yet is valid, matches nothing meanwhile, and is in
# force the instant UniFi creates it. What did NOT change is the honesty half of the
# original fix — the one that stops a typo from being reported as success — and that
# is what these assertions now pin.
setup
conf 'WGSRV=wgsrvNOPE' 'VPN_IFACE=wgclt4'
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a non-existent inbound interface makes apply fail, not log success"
db filter | grep -qE '^FORWARD -i wgsrvNOPE .*-j VPNPBR_FWD_[AB]$'
check $? "...but the guard IS installed for it, so the boot-time gap is closed"
grep -q 'do not exist yet' "$STDERR"
check $? "...and the operator is told which name to check"
[ "$(grep -c 'applied:' "$STDERR")" = 0 ]
check $? "...and nothing logs 'applied' for a configuration that matches no traffic"
st=$("$SCRIPT" status 2>/dev/null); grep -q 'NOT HEALTHY' <<<"$st"
check $? "...and status does not claim HEALTHY"
# Load-bearing for the OTHER half: a second apply must still report failure rather
# than converging to a contented "already correct".
: > "$STDERR"
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "...and it keeps reporting failure once converged, instead of settling down"
teardown

setup
# An unclosed quote: bash abandons the source here, so everything after is lost.
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\nBYPASS_NETS="10.0.0.0/8\nKILLSWITCH=0\n' > "$VPN_PBR_BASE/config"
run apply; rc=$?
[ "$rc" = 2 ]
check $? "a config with a shell syntax error exits 2 instead of using built-in defaults"
[ ! -s "$STUBSTATE/iptables_rules_nat" ]
check $? "...and applies nothing at all"
teardown

group "review regressions: flags work after the subcommand (F13)"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
: > "$CALLS_Q"
"$SCRIPT" apply --dry-run >/dev/null 2>>"$STDERR"
[ ! -s "$CALLS_Q" ]
check $? "'apply --dry-run' previews instead of executing 49 real mutations"
: > "$CALLS_Q"
"$SCRIPT" use wgclt6 --dry-run >/dev/null 2>>"$STDERR"
[ ! -s "$CALLS_Q" ]
check $? "'use <iface> --dry-run' previews too"
grep -q '^VPN_IFACE=wgclt4$' "$VPN_PBR_BASE/config"
check $? "...and a dry-run 'use' does not rewrite the config"
"$SCRIPT" --nonsense apply >/dev/null 2>&1; rc=$?
[ "$rc" -ne 0 ]
check $? "an unknown flag is rejected rather than silently treated as a subcommand"
teardown

group "review regressions: masks and switching (F5, F7, F9, F14)"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000'
run apply
db mangle | grep -q -- 'CONNMARK --restore-mark --nfmask 0x7e0000 --ctmask 0x7e0000'
check $? "a mark with no mask falls back to UniFi's field, never 0xffffffff"
! db mangle | grep -q '0xffffffff'
check $? "...so no rule performs a whole-mark-word overwrite"
teardown

setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run use wgclt9; rc=$?
[ "$rc" -ne 0 ]
check $? "switching to a tunnel with no usable policy is refused"
grep -q '^VPN_IFACE=wgclt4$' "$VPN_PBR_BASE/config"
check $? "...the config still names the working tunnel, so a reboot recovers"
db nat | grep -q -- '-o wgclt4'
check $? "...and the working NAT rule is untouched"
teardown

setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run clear
grep -q '^disabled=1$' "$VPN_PBR_BASE/state"
check $? "clear sets the flag that keeps the watchdog from undoing it"
run apply
grep -q '^disabled=0$' "$VPN_PBR_BASE/state"
check $? "...and an explicit apply re-engages the watchdog"
teardown

# ---------------------------------------------------------------------------
group "teardown: clear must leave nothing behind"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run clear
residue=0
for t in mangle nat filter; do
    db "$t" | grep -qE 'vpnpbr|VPNPBR_' && residue=1
done
db6 filter | grep -q 'vpnpbr' && residue=1
[ "$residue" = 0 ]
check $? "no rule mentioning vpnpbr survives in mangle, nat, filter or IPv6 filter"
ls "$STUBSTATE"/*chain_*VPNPBR_* >/dev/null 2>&1 && residue=1 || residue=0
[ "$residue" = 0 ]
check $? "every private chain was flushed and deleted"
grep -qE -- '-X VPNPBR_PRE_[AB]' "$CALLS"
check $? "chains are explicitly deleted, not merely emptied"

# ---------------------------------------------------------------------------
group "guardrails"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run use nosuchif; rc=$?
[ "$rc" -ne 0 ]
check $? "'use' on a non-existent interface fails"
grep -q '^VPN_IFACE=wgclt4$' "$VPN_PBR_BASE/config"
check $? "...and leaves the working configuration untouched"

setup
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "apply with no VPN selected refuses instead of guessing"

setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run status
check $? "status runs cleanly against an applied configuration"
run install
grep -q 'ExecStart=/data/vpn-pbr/vpn-pbr.sh watch' "$VPN_PBR_SERVICE"
check $? "install writes a unit whose ExecStart is the watchdog"
# Match the directive, not the word: the unit explains in a comment why there is
# no ExecStop, and that comment must not satisfy the assertion.
! grep -qE '^[[:space:]]*ExecStop=' "$VPN_PBR_SERVICE"
check $? "the unit has no ExecStop directive, so stopping the watchdog cannot drop the leak guard"
teardown

# ===========================================================================
# ROUND-2 REVIEW REGRESSIONS
#
# Every assertion below exists because an adversarial review lens reproduced a
# concrete failure against this code. Each names the failure it prevents, because a
# test whose purpose is unclear is a test the next person deletes.
# ===========================================================================

# ---------------------------------------------------------------------------
group "R2: a correct gateway converges, whatever iptables-save re-renders"
# The tool used to compare the rule text it built against the text iptables-save
# printed back. save is a re-renderer, not an echo: it drops `--log-level 4` (the
# default) and adds an explicit `-m tcp`. So the guard chain and the MSS chain could
# NEVER compare equal on a real gateway — they were rebuilt every watchdog pass
# forever, `status` said NOT HEALTHY on a working gateway, and the guard's DROP
# counters were zeroed every 30 seconds. The stubs now reproduce both normalisations,
# so this group fails if anyone reintroduces text comparison.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MSS_CLAMP=1'
run apply
: > "$CALLS_Q"
run apply
[ ! -s "$CALLS_Q" ]
check $? "a second apply issues ZERO mutations even though save re-renders our rules"
# Capture, then grep. `runo status | grep -q ...` looks equivalent and is not: grep -q
# exits the moment it matches, the script writing into the pipe takes SIGPIPE, and
# `set -o pipefail` (line 22) reports the whole pipeline as failed — so the assertion
# fails precisely when the thing it is testing WORKS. Bitten twice in this file.
runo status > "$WORK/status.txt" 2>>"$STDERR"
grep -q 'HEALTHY — live rules match' "$WORK/status.txt"
check $? "...and status reports HEALTHY rather than permanently NOT HEALTHY"
db mangle | grep -qE '^VPNPBR_PRE_[AB] -m comment --comment vpnpbr:g=[0-9a-f]+$'
check $? "each chain carries a convergence marker: a comment, which save round-trips verbatim"
: > "$CALLS_Q"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MSS_CLAMP=1' 'BYPASS_NETS="192.168.0.0/16 172.31.0.0/16"'
run apply
[ -s "$CALLS_Q" ]
check $? "...but a REAL configuration change still rebuilds (the marker is not a rubber stamp)"

# ---------------------------------------------------------------------------
group "R2: UniFi jumping the queue must not silently disable the guard"
# UniFi reprovisions and inserts its own chain at FORWARD position 1. Our jump slides
# to position 2, below a rule that ACCEPTs the traffic, so the guard is never entered
# again. Nothing was deleted, so every presence-based check still passed and status
# reported HEALTHY with reapplies=0 — permanently, silently, while leaking.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
first=$(db filter | awk '$1 == "FORWARD" { print; exit }')
printf '%s' "$first" | grep -q 'VPNPBR_FWD_[AB]'
check $? "precondition: our guard jump is the first rule in FORWARD"
iptables -t filter -I FORWARD 1 -j UBIOS_FORWARD_IN_USER
first=$(db filter | awk '$1 == "FORWARD" { print; exit }')
printf '%s' "$first" | grep -q 'UBIOS_FORWARD_IN_USER'
check $? "precondition: UniFi has now prepended its own chain above ours"
runo status > "$WORK/status2.txt" 2>>"$STDERR"      # capture, not pipe — see note above
grep -q 'NOT HEALTHY' "$WORK/status2.txt"
check $? "a DISPLACED jump reads as NOT HEALTHY (presence alone is not health)"
run apply
first=$(db filter | awk '$1 == "FORWARD" { print; exit }')
printf '%s' "$first" | grep -q 'VPNPBR_FWD_[AB]'
check $? "...and the next apply puts the guard back above UniFi's rule"

# ---------------------------------------------------------------------------
group "R2: --force must not flush a chain that is still in use"
# --force used to work by blanking the snapshot, which made live_slot() return
# nothing, so the rebuild landed in slot A — the slot that was LIVE — and flushed a
# chain FORWARD still pointed at. That is the documented LEAK 2, reached by the one
# flag an operator reaches for when they already suspect something is wrong. It also
# duplicated every jump, permanently, once per invocation, while reporting HEALTHY.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS"
run --force apply
grep -qE 'iptables .*-t filter -N VPNPBR_FWD_B' "$CALLS"
check $? "--force rebuilds into the UNUSED slot (A was live, so B is built)"
# Flushing slot A is CORRECT once the jump has been swapped to B — that is the last
# step of the A/B dance. The defect was flushing A while FORWARD still pointed at it,
# so what matters is the ORDER, not the presence of the -F.
ins=$(line_of 'iptables .*-t filter -I FORWARD 1 -i wgsrv1 .*-j VPNPBR_FWD_B')
flu=$(line_of 'iptables .*-t filter -F VPNPBR_FWD_A')
[ -n "$ins" ] && { [ -z "$flu" ] || [ "$ins" -lt "$flu" ]; }
check $? "...and the new jump is installed BEFORE the old slot is flushed"
run --force apply
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = 1 ]
check $? "...and repeated --force leaves exactly ONE guard jump, not a duplicate per run"
[ "$(db nat | grep -cE '^POSTROUTING .*-j MASQUERADE')" = 1 ]
check $? "...and exactly one MASQUERADE rule"

# ---------------------------------------------------------------------------
group "R2: a refused netfilter command must never cost you the old rules"
# Real iptables exits 4 without acting when it cannot take /run/xtables.lock, and
# UniFi reloads its firewall often. Losing the single command that installs the new
# guard jump used to be followed by deleting the OLD jump anyway — leaving FORWARD
# with no guard at all, while the run logged "applied" and exited 0.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
grep -qE '^iptables -w 5 -t filter -N VPNPBR_FWD_[AB]$' "$CALLS"
check $? "every mutating call passes -w, so it waits for the xtables lock instead of failing"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BYPASS_NETS="192.168.0.0/16 172.31.0.0/16"'
: > "$STDERR"                       # the earlier successful apply logged "applied:" here
STUB_FAIL_RE='-I FORWARD 1 -i wgsrv1' run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "apply REPORTS FAILURE when a command was refused, instead of printing 'applied'"
! grep -q 'applied: wgsrv1' "$STDERR"
check $? "...and never claims success in the log"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" -ge 1 ]
check $? "...and the previous guard jump is STILL INSTALLED, not retired behind a failure"
grep -q 'LEFT IN PLACE' "$STDERR"
check $? "...and the operator is told the old rules were kept deliberately"

# ---------------------------------------------------------------------------
group "R2: the escape hatch must disarm the watchdog before it starts"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run clear; rc=$?
[ "$rc" -eq 0 ]
check $? "clear succeeds on a normal gateway"
grep -q '^disabled=1$' "$VPN_PBR_BASE/state"
check $? "...and the disable flag is set"
# STRUCTURAL: cmd_clear used to remove every rule and THEN set the flag. A watchdog
# pass landing in that window read disabled=0, found the half-removed ruleset
# unhealthy, and reinstated everything including the DROP; the flag then landed and
# permanently stopped the watchdog from ever repairing or removing anything. The
# operator, abroad, was told "all rules removed", still had no internet, and the only
# escape was guessing that clear must be run twice. Order is the whole fix, so order
# is what is asserted.
cl=$(grep -n '^cmd_clear()' "$SCRIPT" | cut -d: -f1)
dis=$(awk -v s="$cl" 'NR > s && /state_set disabled 1/ { print NR; exit }' "$SCRIPT")
clr=$(awk -v s="$cl" 'NR > s && /^[[:space:]]*clear_all$/ { print NR; exit }' "$SCRIPT")
[ -n "$dis" ] && [ -n "$clr" ] && [ "$dis" -lt "$clr" ]
check $? "cmd_clear sets disabled=1 BEFORE clear_all, not after"

# ---------------------------------------------------------------------------
group "R2: dry-run leaves no trace in the audit trail"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS"
run --dry-run clear
[ "$(grep -c '^logger' "$CALLS")" = 0 ]
check $? "a dry-run clear writes NO syslog record (it used to log 'all rules removed')"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = 1 ]
check $? "...and removes nothing"
: > "$CALLS"
run --dry-run apply
[ "$(grep -c '^logger' "$CALLS")" = 0 ]
check $? "a dry-run apply writes no syslog record either"

# ---------------------------------------------------------------------------
group "R2: status must show the counters it promises"
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS"
run status
grep -qE '^iptables -t mangle -n -L VPNPBR_PRE_[AB] ' "$CALLS"
check $? "status lists the LIVE slot chain, not the base name that never exists"
grep -qE '^iptables -t filter -n -L VPNPBR_FWD_[AB] ' "$CALLS"
check $? "...for the leak guard too"

# ---------------------------------------------------------------------------
group "R2: the leak guard's LOG rule is load-bearing and must be asserted"
# Both guards could have their LOG rule deleted with all 130 previous assertions
# still passing — yet that rule is the only evidence a leak was ever blocked.
db filter | grep -qE '^VPNPBR_FWD_[AB] -m limit --limit 6/min -j LOG --log-prefix vpn-pbr-leak-drop:'
check $? "the guard logs drops, rate-limited, with the documented prefix"
log_ln=$(db filter | grep -nE '^VPNPBR_FWD_[AB] .*-j LOG' | head -n1 | cut -d: -f1)
drop_ln=$(db filter | grep -nE '^VPNPBR_FWD_[AB] -j DROP' | head -n1 | cut -d: -f1)
[ -n "$log_ln" ] && [ -n "$drop_ln" ] && [ "$((drop_ln - log_ln))" = 1 ]
check $? "...and it sits immediately before the DROP, so it cannot be unreachable"

# ---------------------------------------------------------------------------
group "R2: a deleted config line must revert to its default"
# STRUCTURAL. The watchdog lives for weeks and re-sources the config each pass.
# Sourcing can only add or overwrite, never remove — so deleting `KILLSWITCH=0` from
# the file used to leave the guard off forever while status reported the opposite.
# Re-running the defaults before each source is what makes a reload behave like a
# fresh process; asserting the ORDER is what stops that being quietly undone.
rc_ln=$(grep -n '^reload_config()' "$SCRIPT" | cut -d: -f1)
sd_ln=$(awk -v s="$rc_ln" 'NR > s && /set_defaults/ { print NR; exit }' "$SCRIPT")
src_ln=$(awk -v s="$rc_ln" 'NR > s && /^[[:space:]]*\. "\$CONF"/ { print NR; exit }' "$SCRIPT")
[ -n "$sd_ln" ] && [ -n "$src_ln" ] && [ "$sd_ln" -lt "$src_ln" ]
check $? "reload_config re-establishes defaults BEFORE sourcing the config"

setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'WATCH_INTERVAL=30s'
run status
grep -q "invalid WATCH_INTERVAL" "$STDERR"
check $? "a non-numeric WATCH_INTERVAL is rejected, not handed to sleep as a spin loop"

# ---------------------------------------------------------------------------
group "R2: uninstall must survive a reboot"
# /etc is rebuilt from the firmware image at boot but /data is not, so leaving the
# boot hook in place meant the next reboot reinstalled the unit, restarted the
# watchdog and reapplied every rule — while README and deploy.sh both claimed
# uninstall undoes everything.
setup
export VPN_PBR_HOOK="$WORK/boot-hook.sh"
printf '#!/bin/sh\nexit 0\n' > "$VPN_PBR_HOOK"; chmod +x "$VPN_PBR_HOOK"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run uninstall
[ ! -e "$VPN_PBR_HOOK" ] && [ -e "$VPN_PBR_HOOK.disabled" ]
check $? "uninstall renames the boot hook, so a reboot cannot resurrect the tool"
grep -q '^disabled=1$' "$VPN_PBR_BASE/state"
check $? "...and sets the disable flag as well"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = 0 ]
check $? "...and the rules really are gone"
unset VPN_PBR_HOOK
teardown

# ===========================================================================
# ROUND-3 REGRESSIONS — findings against the round-2 FIXES themselves.
# Every one of these reproduced against code written to fix an earlier finding,
# which is the whole argument for reviewing fixes as carefully as features.
# ===========================================================================

# ---------------------------------------------------------------------------
group "R3: a chain we could not finish building must never be hooked"
# The round-2 fix propagated build_chain's exit status but then hooked the chain
# anyway — contradicting build_chain's own docstring. One refused `-A ... -j DROP`
# put a guard chain with NO DROP at FORWARD position 1. That first pass was still
# safe (traffic fell through to the complete old chain), but the NEXT pass saw the
# incomplete slot as live, picked the complete one as "unused", and flushed it while
# FORWARD was still jumping into it. Nine execs later the traveller was on the home WAN.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
live_before=$(db filter | awk '$1 == "FORWARD" && /-j VPNPBR_FWD_/ { for (i=1;i<=NF;i++) if ($i=="-j") { print $(i+1); exit } }')
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BYPASS_NETS="192.168.0.0/16 172.31.0.0/16"'
: > "$CALLS"; : > "$STDERR"
STUB_FAIL_RE='-A VPNPBR_FWD_B -j DROP' run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a refused rule append makes apply fail"
! grep -qE -- '-I FORWARD 1 -i wgsrv1 .*-j VPNPBR_FWD_B' "$CALLS"
check $? "...and the incomplete chain is NEVER hooked"
grep -qE -- '-X VPNPBR_FWD_B' "$CALLS"
check $? "...and the half-built slot is destroyed rather than left for the next pass"
[ "$(db filter | grep -cE "^FORWARD .*-j ${live_before}\$")" = 1 ]
check $? "...and the previously working guard jump is untouched"
# Now the decisive part: the NEXT pass must not flush the chain that jump points at.
: > "$CALLS"
run apply
flush=$(grep -n -- "-F ${live_before}\$" "$CALLS" | head -1 | cut -d: -f1)
unhook=$(grep -n -- "-D FORWARD -i wgsrv1 .*-j ${live_before}\$" "$CALLS" | head -1 | cut -d: -f1)
[ -z "$flush" ] || { [ -n "$unhook" ] && [ "$unhook" -lt "$flush" ]; }
check $? "the following pass never flushes the live chain before unhooking it"

# ---------------------------------------------------------------------------
group "R3: an unreadable firewall is not an empty firewall"
# iptables-save has no -w, so it fails outright during a UniFi firewall reload. The
# round-2 code discarded that failure and kept the empty string, and every consumer
# then concluded our rules were absent: the rebuild landed in whichever slot was
# actually live and flushed it. `status` read HEALTHY afterwards.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
before=$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')
: > "$CALLS"; : > "$STDERR"
STUB_SAVE_FAIL=filter run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "apply refuses when a table could not be read"
! grep -qE -- '-F VPNPBR_FWD_[AB]' "$CALLS"
check $? "...and flushes nothing"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = "$before" ]
check $? "...and leaves the installed rules exactly as they were"
: > "$STDERR"
STUB_SAVE_FAIL=filter run clear; rc=$?
[ "$rc" -ne 0 ]
check $? "clear does not report success when it cannot verify the rules are gone"
grep -q 'cannot confirm' "$STDERR"
check $? "...and says so, with a by-hand check to run instead"

# ---------------------------------------------------------------------------
group "R3: status must not execute its own output"
# A trailing '# READ-ONLY PROBE' comment added to a line ending in a continuation
# backslash turned that backslash into an escaped SPACE, so bash ran the following
# line as a command and status printed "unit MISSING — run: vpn-pbr install:
# command not found". The suite never noticed because nothing asserted on status text.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
runo status > "$WORK/st3.txt" 2>"$WORK/st3err.txt"
! grep -q 'command not found' "$WORK/st3.txt" "$WORK/st3err.txt"
check $? "status produces no shell errors"
grep -qE 'service +: .*\((unit installed|unit MISSING)' "$WORK/st3.txt"
check $? "...and actually reports whether the unit is installed"
# And it must not promise a repair that the disable flag guarantees cannot happen.
run clear
runo status > "$WORK/st4.txt" 2>>"$STDERR"
! grep -q 'the watchdog re-applies within' "$WORK/st4.txt"
check $? "after clear, status does not promise an automatic re-apply"
grep -q "NOT APPLIED" "$WORK/st4.txt"
check $? "...it says the watchdog was deliberately disabled, and how to re-engage"

# ---------------------------------------------------------------------------
group "R3: the shipped example config must not arm the gateway"
# deploy.sh seeds the live config from config.example AND installs the boot hook, so
# anything set in the example is what a fresh gateway applies by itself at the next
# reboot. It shipped VPN_IFACE=wgclt4 with KILLSWITCH=1.
EX="$HERE/../data/vpn-pbr/config.example"
grep -qE '^VPN_IFACE=$' "$EX"
check $? "config.example leaves VPN_IFACE empty, so a fresh install steers nothing"
! grep -qE '^CANDIDATE_RE=' "$EX"
check $? "config.example does not re-declare CANDIDATE_RE (its copy had gone stale)"
# The staleness that motivated the rule: the example's pattern had lost tunovpnc,
# which a real UDM SE on 5.1.26 uses, so seeding from it hid a working tunnel.
grep -q 'tunovpnc' "$SCRIPT"
check $? "the script's own default still recognises tunovpnc (observed on the device)"
teardown

# ===========================================================================
# ROUND-4 REGRESSIONS — the fixes reviewed their fixes, and mutation testing
# showed several of the round-2/3 features had no load-bearing assertion at all:
# take_lock(), the defensive unhook loop, and converged()'s rule-count check could
# each be deleted outright with the whole suite still green. A feature with no test
# that fails when you remove it is not tested, it is merely present.
# ===========================================================================

# ---------------------------------------------------------------------------
group "R4: convergence must notice a chain that lost a rule"
# converged() compares the marker digest AND the rule count. Deleting the count check
# passed 181/181, because nothing ever presented a chain carrying the right marker
# with the wrong contents — which is exactly the state a partial flush leaves behind.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
slot=$(db filter | awk '$1 == "FORWARD" && /-j VPNPBR_FWD_/ { for (i=1;i<=NF;i++) if ($i=="-j") { print $(i+1); exit } }')
# Delete the DROP from the live guard, leaving the marker intact — a guard chain that
# now lets everything through while still claiming, by its marker, to be correct.
iptables -t filter -D "$slot" -j DROP
! db filter | grep -qE "^${slot} -j DROP$"
check $? "precondition: the guard chain has lost its DROP but kept its marker"
runo status > "$WORK/r4a.txt" 2>>"$STDERR"
grep -q 'NOT HEALTHY' "$WORK/r4a.txt"
check $? "a chain with the right marker but a missing rule is NOT HEALTHY"
run apply
db filter | grep -qE "^VPNPBR_FWD_[AB] -j DROP$"
check $? "...and the next apply restores the DROP"

# ---------------------------------------------------------------------------
group "R4: an unreadable dump is rejected even when the command succeeds"
# snap_dump requires a ':' chain line. Removing that check left only the exit-status
# test, so a dump that succeeds but returns garbage (or a truncated read) would be
# accepted as an accurate picture of an empty firewall.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
before=$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')
cat > "$WORK/stubs/iptables-save" <<'EOS'
#!/bin/bash
# Exits 0 but emits no chain lines: the shape of a truncated or confused dump.
printf '*%s\nCOMMIT\n' "${2:-filter}"
exit 0
EOS
chmod +x "$WORK/stubs/iptables-save"
: > "$CALLS"; : > "$STDERR"
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a chain-less dump is treated as unreadable, not as an empty firewall"
! grep -qE -- '-F VPNPBR_FWD_[AB]' "$CALLS"
check $? "...so nothing is flushed"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = "$before" ]
check $? "...and the live rules are untouched"

# ---------------------------------------------------------------------------
group "R4: IPv6 being unreadable must not cost you IPv4 protection"
# The first version of the integrity check folded the OPTIONAL v6 dump into the same
# flag as the three mandatory v4 ones, so a gateway whose ip6tables filter table could
# not be read installed NOTHING — no marking, no IPv4 guard — on every pass, forever.
setup
# rm -f FIRST: setup() makes ip6tables-save a SYMLINK to iptables-save, and a
# redirection follows a symlink — so writing here without removing it would replace
# the IPv4 save stub too, breaking the very thing this group asserts is unaffected.
rm -f "$WORK/stubs/ip6tables-save"
cat > "$WORK/stubs/ip6tables-save" <<'EOS'
#!/bin/bash
echo "ip6tables-save: can't initialize ip6tables table filter" >&2
exit 3
EOS
chmod +x "$WORK/stubs/ip6tables-save"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply; rc=$?
[ "$rc" -eq 0 ]
check $? "apply succeeds when only the IPv6 table is unreadable"
db mangle | grep -qE '^VPNPBR_PRE_[AB] -j MARK --set-xmark'
check $? "...the IPv4 marking rules are installed"
[ "$(db filter | grep -cE '^FORWARD .*-j VPNPBR_FWD_[AB]')" = 1 ]
check $? "...and the IPv4 leak guard is hooked"
grep -q 'IPv6 filter table cannot be read' "$STDERR"
check $? "...and the operator is told IPv6 is unmanaged, not left to guess"

# ---------------------------------------------------------------------------
group "R4: the defensive unhook must not strip an interface's only jump"
# With two inbound servers, a partially-failed pass leaves wgsrv1 pointing at the new
# slot and tlprt0 at the old one. The round-3 unhook loop then deleted tlprt0's ONLY
# guard jump before rebuilding, leaving it unprotected for a dozen execs. Deleting the
# whole loop passed 181/181, so nothing was watching either way.
setup
# NOTE THE QUOTING. `conf 'WGSRV=wgsrv1 tlprt0'` writes an unquoted assignment, which
# the config is SOURCED as shell — so it would mean "run the command tlprt0 with
# WGSRV=wgsrv1", silently leaving one server interface and testing nothing. The suite
# already documents this trap above; it was then walked into here.
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt4'
run apply
[ "$(db filter | grep -cE '^FORWARD -i tlprt0 .*-j VPNPBR_FWD_[AB]')" = 1 ]
check $? "precondition: both servers have a guard jump"
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt4' 'BYPASS_NETS="192.168.0.0/16 172.31.0.0/16"'
STUB_FAIL_RE='-I FORWARD 1 -i tlprt0' run apply
[ "$(db filter | grep -cE '^FORWARD -i tlprt0 .*-j VPNPBR_FWD_[AB]')" -ge 1 ]
check $? "after a refused jump for tlprt0, its previous guard jump survives"
# Replay the NEXT pass's mutations over the real starting state and assert tlprt0 is
# never left with zero guard jumps at any point in the sequence.
db filter | grep -E '^FORWARD .*-j VPNPBR_FWD_[AB]' > "$WORK/pre.txt"
: > "$CALLS_Q"
run apply
python3 - "$WORK/pre.txt" "$CALLS_Q" <<'EOP'
import sys, re
live = set()
for ln in open(sys.argv[1]):
    m = re.search(r'-i (\S+) .*-j (VPNPBR_FWD_[AB])', ln)
    if m: live.add(m.groups())
gap = None
for ln in open(sys.argv[2]):
    m = re.search(r'-([ID]) FORWARD (?:1 )?-i (\S+) .*-j (VPNPBR_FWD_[AB])', ln)
    if not m: continue
    op, ifc, tgt = m.groups()
    live.add((ifc, tgt)) if op == "I" else live.discard((ifc, tgt))
    if gap is None and not any(i == "tlprt0" for i, _ in live):
        gap = ln.strip()
if gap: print("tlprt0 unprotected after:", gap, file=sys.stderr)
sys.exit(1 if gap else 0)
EOP
check $? "tlprt0 is never left without a guard jump during the repair"

# ---------------------------------------------------------------------------
group "R4: uninstall must verify, not announce"
# cmd_clear got an emptiness check in round 3; cmd_uninstall makes the same promise
# and got neither that nor a test of load_snapshot's result, so with the firewall
# unreadable it deleted nothing and still logged "rules cleared".
setup
export VPN_PBR_HOOK="$WORK/bh.sh"; printf '#!/bin/sh\nexit 0\n' > "$VPN_PBR_HOOK"; chmod +x "$VPN_PBR_HOOK"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$STDERR"
STUB_SAVE_FAIL=all run uninstall; rc=$?
[ "$rc" -ne 0 ]
check $? "uninstall reports failure when it could not remove the rules"
! grep -q 'watchdog removed and rules cleared' "$STDERR"
check $? "...and does not claim the rules were cleared"
grep -q 'STILL INSTALLED' "$STDERR"
check $? "...and says the rules are still in force, with how to check"
unset VPN_PBR_HOOK

# ---------------------------------------------------------------------------
group "R4: the lock actually serialises"
# take_lock() could be replaced by `return 0` with the entire suite still green.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
export VPN_PBR_LOCK="$WORK/testlock"
run apply
# Hold the lock the way the code would, then prove a second invocation refuses rather
# than planning from a snapshot the holder is about to invalidate. Which mechanism is
# in play depends on the machine, so exercise whichever one this system will use —
# testing only the mkdir fallback on a host that has flock would assert nothing.
if command -v flock >/dev/null 2>&1; then
    exec 8>>"$VPN_PBR_LOCK"; flock -n 8
    holder=flock
else
    mkdir -p "$VPN_PBR_LOCK.d"; printf '%s\n' "$$" > "$VPN_PBR_LOCK.d/pid"
    holder=mkdir
fi
: > "$STDERR"
VPN_PBR_LOCK_WAIT=2 run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a second mutating invocation refuses while another holds the lock ($holder)"
grep -q 'held the lock' "$STDERR"
check $? "...and explains why, naming the risk of two writers"
if [ "$holder" = flock ]; then flock -u 8; exec 8>&-; else rm -rf "$VPN_PBR_LOCK.d"; fi
run apply; rc=$?
[ "$rc" -eq 0 ]
check $? "...and succeeds once the lock is released"
# A lock directory left by a power cut must not wedge the gateway forever. This is
# the mkdir fallback's own hazard, so force that path by hiding flock behind a stub
# that reports it as missing — the state a gateway without util-linux's flock is in.
export VPN_PBR_LOCK_MODE=mkdir
mkdir -p "$VPN_PBR_LOCK.d"; printf '%s\n' "$$" > "$VPN_PBR_LOCK.d/pid"
touch -d '2 hours ago' "$VPN_PBR_LOCK.d" 2>/dev/null || touch -t 200001010000 "$VPN_PBR_LOCK.d"
: > "$STDERR"
VPN_PBR_LOCK_WAIT=2 VPN_PBR_LOCK_STALE_MIN=5 run apply; rc=$?
[ "$rc" -eq 0 ]
check $? "an ancient lock directory is reclaimed instead of wedging every subcommand"
grep -q 'older than' "$STDERR"
check $? "...and the reclaim is reported rather than silent"
unset VPN_PBR_LOCK_MODE
unset VPN_PBR_LOCK

# ---------------------------------------------------------------------------
group "R4: state_set really does fail loudly"
# `if ! { ...; } > "$tmp"` does not see a failed redirection in bash, so this
# function reported success on an unwritable /data — silently defeating the fix that
# was supposed to make the escape hatch trustworthy.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
chmod 500 "$VPN_PBR_BASE"
: > "$STDERR"
run clear; rc=$?
chmod 700 "$VPN_PBR_BASE"
grep -q 'not persisted\|could not persist' "$STDERR"
check $? "an unwritable state directory is reported, not swallowed"

# ---------------------------------------------------------------------------
group "R4: the shipped boot hook is executed, not merely present"
# The hook is what runs at every boot, and no test had ever run it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
HOOKSRC="$HERE/../data/on_boot.d/25-vpn-pbr.sh"
out=$(VPN_PBR_DRYRUN=1 sh "$HOOKSRC" 2>&1 || true)
grep -q 'vpn-pbr' <<<"$out"
check $? "the real boot hook runs and produces output under dry-run"
! grep -q 'command not found\|syntax error' <<<"$out"
check $? "...with no shell errors"

# ---------------------------------------------------------------------------
group "R5: the escape hatch cannot be undone by an in-flight watchdog pass"
# The watchdog reads `disabled` once at the top of a pass, then spends a second or two
# inside healthy() WITHOUT the lock. A `clear` landing in that window used to be
# guaranteed to lose: cmd_apply took the freed lock afterwards and never looked at the
# flag again, so it reinstalled every rule — DROP included — and reset disabled to 0.
# The operator, abroad and cut off, was told the escape hatch worked.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
run clear
# Simulate precisely the in-flight pass: an apply that BEGAN before the clear, i.e. one
# that identifies itself as the watchdog. It must decline, because the flag it is
# reading was written by the clear it raced.
: > "$CALLS_Q"
VPN_PBR_FROM_WATCHDOG=1 run apply; rc=$?
# 3, not 0. "I stood down on purpose" has to be distinguishable from "I applied
# successfully", because cmd_watch logs "apply succeeded again after N failed
# attempt(s)" on a 0 — announcing a repair to the operator who had just switched
# everything off. It must not be 1 either, or the watchdog would count it as a failure
# and back off as though something were broken.
[ "$rc" -eq 3 ]
check $? "a watchdog-initiated apply after 'clear' reports 'stood down' (3), not success"
[ ! -s "$CALLS_Q" ]
check $? "...and issues NOT ONE netfilter mutation, so the clear stands"
[ "$(sed -n 's/^disabled=//p' "$VPN_PBR_BASE/state" | tail -1)" = 1 ]
check $? "...and does not re-arm the tool behind the operator's back"
# The other half of the contract, and the reason this cannot just be "apply always
# obeys the flag": a HUMAN typing apply is the documented way back from clear.
run apply; rc=$?
[ "$rc" -eq 0 ] && db filter | grep -qE '^VPNPBR_FWD_[AB] .*-j DROP'
check $? "...while an operator-initiated apply still re-engages, as documented"
[ "$(sed -n 's/^disabled=//p' "$VPN_PBR_BASE/state" | tail -1)" = 0 ]
check $? "...and clears the flag"
teardown

# ---------------------------------------------------------------------------
group "R5: ...and the same, proven against the REAL watchdog loop"
# The test above drives cmd_apply directly, which is precise but relies on the harness
# agreeing with cmd_watch about what a watchdog pass is. This one takes no such word:
# it starts the actual `watch` loop, waits for a pass to enter healthy(), and runs the
# real `clear` while it is in there. It costs about 20 seconds of wall clock, which is
# the price of the only assertion that would have caught the original defect.
#
# HOW THE WINDOW IS WIDENED, AND WHY IT IS WIDENED ASYMMETRICALLY. healthy() spends
# most of its time in four `iptables-save` dumps, so a 1s delay per dump stretches the
# window to a few seconds. But `clear` reads the firewall twice as well, and slowing
# BOTH means clear's own reads outlast the window it is supposed to land inside — the
# race then cannot be observed at all, and the test silently proves nothing. So the
# delay is opt-in via SLOWSAVE, which only the watchdog is launched with.
#
# THIS TEST WAS VERIFIED AGAINST THE BROKEN CODE. Run it with commit 2fafd77's
# vpn-pbr.sh and it fails: disabled comes back 0, applies increments, and every rule
# returns. A timing test that has never been seen to fail is not evidence.
setup
mkdir -p "$WORK/real"
mv "$WORK/stubs/iptables-save" "$WORK/real/iptables-save"
ln -sf iptables-save "$WORK/real/ip6tables-save"
# `rm -f` FIRST, AND THAT IS NOT TIDINESS. setup() made stubs/ip6tables-save a
# SYMLINK to stubs/iptables-save. A shell redirection follows a symlink and writes to
# its target, so writing the two wrappers in this loop overwrote the IPv4 stub with
# the IPv6 one's body — every `iptables-save` then reported the ip6tables rule
# database, which is empty. `clear` consequently found no rules to delete, deleted
# none, and verify_empty confirmed the firewall was empty; the test failed with rules
# still installed and pointed the finger at the code, which was fine. This is the
# second time this exact symlink has eaten an edit, hence the comment.
for b in iptables-save ip6tables-save; do
    rm -f "$WORK/stubs/$b"
    printf '#!/bin/bash\n[ "${SLOWSAVE:-0}" = 1 ] && sleep 1\nexec "%s/real/%s" "$@"\n' "$WORK" "$b" > "$WORK/stubs/$b"
done
chmod +x "$WORK/stubs"/* "$WORK/real"/*
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'WATCH_INTERVAL=5'
export VPN_PBR_LOCK="$WORK/racelock"
run apply
before=$(db filter | grep -c vpnpbr)
[ "$before" -gt 0 ]
check $? "baseline: the watchdog has something to fight over ($before filter rules)"
SLOWSAVE=1 "$SCRIPT" watch > "$WORK/watch.log" 2>&1 &
WD=$!
sleep 2.5                        # a pass has started and is inside healthy()
run clear; rc=$?
sleep 15                         # let that in-flight pass finish whatever it decided
kill "$WD" 2>/dev/null; wait "$WD" 2>/dev/null
unset VPN_PBR_LOCK
[ "$rc" -eq 0 ]
check $? "clear, run while a watchdog pass is inside healthy(), reports success"
[ "$(db filter | grep -c vpnpbr)" = 0 ] && [ "$(db mangle | grep -c vpnpbr)" = 0 ] &&
[ "$(db nat | grep -c vpnpbr)" = 0 ] && [ "$(db6 filter | grep -c vpnpbr)" = 0 ]
check $? "...and the rules are STILL gone once that pass has run to completion"
[ "$(sed -n 's/^disabled=//p' "$VPN_PBR_BASE/state" | tail -1)" = 1 ]
check $? "...and the tool has not re-armed itself"
! grep -q 'applied:' "$WORK/watch.log"
check $? "...and the watchdog never logged an apply it should not have performed"
teardown

# ---------------------------------------------------------------------------
group "R5: a MARK_OVERRIDE spelling the kernel renders differently must still converge"
# `iptables-save` re-renders marks as lowercase 0x and DROPS a 0xffffffff mask. The
# NAT rule is the last exact-text comparison in the tool, so an uppercase, decimal or
# full-mask override made it compare unequal on every pass for ever: permanent false
# "NOT HEALTHY", plus a nat-table rewrite and a /data write every WATCH_INTERVAL.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0xffffffff'
run apply
: > "$CALLS_Q"
run apply; rc=$?
[ "$rc" -eq 0 ] && [ ! -s "$CALLS_Q" ]
check $? "a full-mask MARK_OVERRIDE converges: the second apply emits nothing"
st=$("$SCRIPT" status 2>/dev/null); grep -q 'HEALTHY — live rules match' <<<"$st"
check $? "...and status says HEALTHY instead of crying wolf for ever"
[ "$(db nat | grep -c -- '--comment vpnpbr -j MASQUERADE')" = 1 ]
check $? "...with exactly one MASQUERADE rule, not one per pass"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6A0000/0x7E0000'
run apply
: > "$CALLS_Q"
run apply
[ ! -s "$CALLS_Q" ]
check $? "an UPPERCASE MARK_OVERRIDE converges too (canon_mark lowercases it)"
db nat | grep -q -- '--mark 0x6a0000/0x7e0000'
check $? "...and the rule is written in the kernel's own spelling"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=6946816/8257536'
run apply
: > "$CALLS_Q"
run apply
[ ! -s "$CALLS_Q" ]
check $? "a DECIMAL MARK_OVERRIDE converges as well"
teardown
setup
# An unparseable mark must not flow into the emitted rules. Fail closed instead.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=lolwat'
: > "$STDERR"
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a MARK_OVERRIDE that is not a number is refused, not interpolated"
grep -q 'cannot parse the firewall mark' "$STDERR"
check $? "...and says so in words the operator can act on"
! db nat | grep -q 'lolwat'
check $? "...and no rule carries the garbage value"
teardown

# ---------------------------------------------------------------------------
group "R5: ip rule selectors are an allowlist, so an unknown one cannot be adopted"
# The old blocklist named six selectors and accepted the other eight. `to` is not
# hypothetical: the operator's own captured rule table has five destination-scoped
# rules. A `to`-scoped fwmark rule would be adopted as if it steered everything, and
# with the kill switch off that turns straight into browsing from the home IP.
setup
sed -i 's|^32508:\tfrom all fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4$|32508:\tfrom all to 100.64.0.0/10 fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4|' "$WORK/stubs/ip"
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q ' no '
check $? "a destination-scoped fwmark rule is NOT adopted as this tunnel's mark"
sed -i 's|^32508:\tfrom all to 100.64.0.0/10 fwmark|32508:\tfrom all uidrange 1000-1000 fwmark|' "$WORK/stubs/ip"
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q ' no '
check $? "...nor is a uidrange-scoped one (the allowlist rejects what it has not seen)"
sed -i 's|^32508:\tfrom all uidrange 1000-1000 fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4|32508:\tfrom all fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4 protocol static|' "$WORK/stubs/ip"
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q '0x6a0000/0x7e0000'
check $? "...but a plain rule with iproute2's trailing 'protocol' IS still accepted"
teardown

# ---------------------------------------------------------------------------
group "R5: KILLSWITCH=0 actually restores internet when the tunnel is down"
# Recovery rung 3. With the tunnel down, resolve_mark fails and the degraded path used
# to call preserve_live_marking unconditionally — so turning the kill switch off
# removed the DROP but kept stamping every packet into a table UniFi had replaced with
# `blackhole default`. The operator removed the kill switch and still had no internet.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
db mangle | grep -q -- '-j MARK --set-xmark'
check $? "baseline: marking is installed while the tunnel is healthy"
# The tunnel goes down: UniFi replaces the default route with a blackhole.
sed -i 's|^default dev wgclt4 table 178.wgclt4.*|blackhole default table 178.wgclt4 proto PBR|' "$WORK/stubs/ip"
# FIRST, with the kill switch still ON. The marking must be PRESERVED: the guard is
# dropping the traffic anyway, so ripping the marking out and putting it back on every
# poll would churn the mangle table for no benefit at all. Asserting this before the
# KILLSWITCH=0 case is what stops the fix below from becoming "always delete it".
run apply
db mangle | grep -q -- '-j MARK --set-xmark'
check $? "with the tunnel down and the kill switch ON, the marking is preserved"
db filter | grep -qE '^VPNPBR_FWD_[AB] .*-j DROP'
check $? "...and the guard keeps failing closed"
# NOW the operator, cut off, works down the recovery ladder and turns it off.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
: > "$STDERR"
run apply
! db filter | grep -qE '^VPNPBR_FWD_[AB] .*-j DROP'
check $? "KILLSWITCH=0 removes the DROP (this already worked)"
! db mangle | grep -q -- '-j MARK --set-xmark'
check $? "...and now removes the MARKING too, so traffic is not steered into a hole"
grep -q 'LEAVES BY THE NORMAL WAN' "$STDERR"
check $? "...and says plainly that this is a leak, not a fix"
teardown

# ---------------------------------------------------------------------------
group "R5: routing the tunnel out a non-VPN interface is refused, not certified"
# The one member of this family that used to fail OPEN. `use eth8` (the WAN) built a
# "guard" whose first rule exempted eth8, marked every packet into the WAN table, and
# MASQUERADEd the traveller onto the home public address — then reported HEALTHY.
setup
conf 'WGSRV=wgsrv1'
: > "$STDERR"; : > "$CALLS_Q"
run use eth8; rc=$?
[ "$rc" -ne 0 ]
check $? "'use eth8' — the WAN — is refused"
[ ! -s "$CALLS_Q" ]
check $? "...with no rule installed at all"
! grep -q '^VPN_IFACE=eth8' "$VPN_PBR_BASE/config" 2>/dev/null
check $? "...and nothing written to persistent storage"
grep -q 'exact leak this tool exists to prevent' "$STDERR"
check $? "...and the refusal explains what would have happened"
# The config file is hand-editable and the boot hook applies it unattended, so cmd_use
# alone cannot be the gate.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=eth8'
: > "$STDERR"; : > "$CALLS_Q"
run apply; rc=$?
[ "$rc" -ne 0 ] && [ ! -s "$CALLS_Q" ]
check $? "a hand-edited VPN_IFACE=eth8 is refused by apply too, not just by use"
st=$("$SCRIPT" status 2>/dev/null); ! grep -q 'HEALTHY — live rules match' <<<"$st"
check $? "...and status never certifies it"
# The escape hatch for a tunnel this tool's naming pattern does not recognise.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=eth8' 'ALLOW_NON_VPN_IFACE=1'
run apply; rc=$?
[ "$rc" -eq 0 ]
check $? "ALLOW_NON_VPN_IFACE=1 is a deliberate, persistent opt-in that works"
teardown

# ---------------------------------------------------------------------------
group "R5: repeated explanations are printed once per process, not once per pass"
# warn() writes stderr AND forks `logger`. Unguarded, the no-mask explanation cost six
# journal records and six forks per watchdog pass for ever, burying the one line the
# operator was looking for. This is the third time the file has needed this guard.
setup
sed -i 's|^32508:\tfrom all fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4$|32508:\tfrom all fwmark 0x6a0000 lookup 178.wgclt4|' "$WORK/stubs/ip"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'WATCH_INTERVAL=5'
: > "$STDERR"
run apply
n=$(grep -c 'with NO mask' "$STDERR")
[ "$n" = 1 ]
check $? "the unmasked-fwmark explanation appears once per run, not once per resolve ($n)"
# `status` is the opposite case: a human is reading and the explanation is the point.
: > "$STDERR"
"$SCRIPT" status >/dev/null 2>>"$STDERR"
grep -q 'with NO mask' "$STDERR"
check $? "...but 'status' resets the guard and prints it in full"
teardown
setup
# Same guard on the unreadable-IPv4-firewall path, which runs twice per watchdog pass.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
: > "$STDERR"
STUB_SAVE_FAIL=mangle run apply
n=$(grep -c 'could not read the current IPv4 firewall' "$STDERR")
[ "$n" = 1 ]
check $? "an unreadable IPv4 firewall is reported once per run, not per snapshot ($n)"
teardown

# ---------------------------------------------------------------------------
group "R5: 'degraded' clears when the gateway recovers"
# It was set by three paths and cleared by one, so a single transient snapshot failure
# latched it on for ever — status then printed HEALTHY and degraded=1 together, and
# even running `apply` by hand landed on the "already correct" fast path and left it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
STUB_SAVE_FAIL=mangle run apply
[ "$(sed -n 's/^degraded=//p' "$VPN_PBR_BASE/state" | tail -1)" = 1 ]
check $? "a transient unreadable firewall sets degraded=1"
run apply                       # firewall readable again; rules were never touched
[ "$(sed -n 's/^degraded=//p' "$VPN_PBR_BASE/state" | tail -1)" = 0 ]
check $? "...and the 'already correct' fast path clears it once the gateway recovers"
teardown

# ---------------------------------------------------------------------------
group "R5: status never promises a repair that cannot happen"
# Two of the three ways to reach the false promise were fixed earlier. The third — the
# watchdog is running and every pass fails — is the state a fresh deployment reboots
# into, because deploy.sh seeds VPN_IFACE empty on purpose.
setup
conf 'WGSRV=wgsrv1'             # no VPN_IFACE: nothing to apply, ever
st=$("$SCRIPT" status 2>/dev/null)
! grep -q 'watchdog re-applies within' <<<"$st"
check $? "with no tunnel selected, status does not promise an automatic repair"
grep -q 'vpn-pbr use <iface>' <<<"$st"
check $? "...and names the command that actually fixes it"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
sed -i 's|^default dev wgclt4 table 178.wgclt4.*|blackhole default table 178.wgclt4 proto PBR|' "$WORK/stubs/ip"
run apply                        # fails: no usable policy -> degraded=1
st=$("$SCRIPT" status 2>/dev/null)
grep -q 'its last apply FAILED' <<<"$st"
check $? "when the watchdog is retrying rather than repairing, status says exactly that"
teardown

# ---------------------------------------------------------------------------
group "R5: the steering probe asks about FORWARDED traffic, not just the router's own"
# `ip route get <dst> mark <m>` is an OUTPUT-path lookup. The traffic this tool steers
# is forwarded, which is an INPUT-path lookup and the only one that can observe the
# `iif ... goto` rules that make up half this device's rule table.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
st=$("$SCRIPT" status 2>/dev/null)
grep -q 'forwarded from wgsrv1 (input path)' <<<"$st"
check $? "status probes the forwarded path explicitly and labels it"
grep -q 'locally-generated (output path)' <<<"$st"
check $? "...and labels the old probe honestly rather than letting it stand for both"
grep -q 'route get 1.1.1.1 mark 0x6a0000 iif wgsrv1 from ' "$CALLS"
check $? "...using the iif+from form the kernel requires for an input-path lookup"
teardown

# ---------------------------------------------------------------------------
group "R5: --explain annotates the preview without changing what it does"
# The operator asked for this because a 42-line preview they did not understand was
# more frightening than the 7 commands they used to paste by hand. An explanation
# feature is only worth having if it cannot alter behaviour, and there is one specific
# way it could: cmd_apply and healthy() decide "already correct" by running the planner
# in preview mode and testing whether the output is EMPTY. A comment is output. If
# explain() fired during those internal previews the gateway would look permanently
# stale and the watchdog would rewrite UniFi's firewall every single poll, for ever —
# the exact failure class this project has already had twice, arriving through a
# documentation feature. That is what the last two assertions here exist to catch.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
"$SCRIPT" --explain apply > "$WORK/x.txt" 2>>"$STDERR"
grep -q '^# === IPv4 LEAK GUARD' "$WORK/x.txt" && grep -q '^# === NAT' "$WORK/x.txt"
check $? "--explain labels each block of the plan"
[ ! -s "$CALLS_Q" ]
check $? "--explain implies --dry-run: it mutated nothing"
# EVERY line it adds must start with '#', or it stops being pipeable into a shell and
# the equality test's annotation-stripping stops being sound.
! grep -qvE '^#|^iptables |^ip6tables |^systemctl ' "$WORK/x.txt"
check $? "...and every added line is a '#' comment, so the output stays pipeable"
grep -v '^#' "$WORK/x.txt" > "$WORK/x.cmds"
VPN_PBR_DRYRUN=1 "$SCRIPT" apply 2>>"$STDERR" | grep -v '^#' > "$WORK/plain.cmds"
diff -u "$WORK/plain.cmds" "$WORK/x.cmds" > "$WORK/xdiff.txt" 2>&1
check $? "...and stripping the comments gives byte-identical commands to a plain dry-run"
[ -s "$WORK/xdiff.txt" ] && sed 's/^/      /' "$WORK/xdiff.txt"
# THE TRAP. With EXPLAIN exported, a real apply must still converge to "nothing to do".
export VPN_PBR_EXPLAIN=1
run apply
: > "$CALLS_Q"; : > "$STDERR"
run apply; rc=$?
[ "$rc" -eq 0 ] && [ ! -s "$CALLS_Q" ]
check $? "an already-correct gateway still emits ZERO commands with VPN_PBR_EXPLAIN=1"
# Emitting no commands is necessary but not sufficient. The fast path is what skips
# the state write as well, and taking the slow path every poll is a /data write every
# 30 seconds for the life of the gateway — flash wear for no change at all.
grep -q 'nothing to do' "$STDERR"
check $? "...and it takes the 'already correct' fast path, not the full rebuild path"
out=$(runo status 2>/dev/null); grep -q 'HEALTHY — live rules match' <<<"$out"
check $? "...and healthy() is not fooled by annotations either"
unset VPN_PBR_EXPLAIN
teardown

# ---------------------------------------------------------------------------
group "R6: usage must not execute the shell snippets it documents"
# `vpn-pbr --help` and every unknown-flag error print a heredoc. That heredoc is
# UNQUOTED, because its last line interpolates $CONF and $STATE — which makes it a
# double-quoted context in which bash performs command substitution. A line of help
# text documenting the dry-run pipeline with markdown-style backticks around
# grep -v '^#' therefore RAN that grep, which with no file argument reads standard
# input and blocks for ever. Help hung halfway through printing, on an interactive
# shell, on the gateway the operator was trying to repair.
#
# It survived five review rounds because every earlier test invoked the script with
# stdin already at EOF, where the stray grep returns instantly and nothing looks
# wrong. The fifo is the entire point of this test: stdin that never ends is what
# turns a silent bug into a visible hang.
setup
mkfifo "$WORK/nostdin"
sleep 30 > "$WORK/nostdin" &          # a writer that never closes
WRITER=$!
timeout 8 "$SCRIPT" --help < "$WORK/nostdin" >/dev/null 2>&1; rc=$?
[ "$rc" -ne 124 ]
check $? "--help finishes instead of blocking when stdin never reaches EOF"
timeout 8 "$SCRIPT" --nonsense apply < "$WORK/nostdin" >/dev/null 2>&1; rc=$?
[ "$rc" -ne 124 ]
check $? "...and so does the unknown-flag path, which prints the same heredoc"
kill "$WRITER" 2>/dev/null
out=$("$SCRIPT" --help </dev/null 2>&1)
grep -q "grep -v '\^#'" <<<"$out"
check $? "...and the help text still documents the comment-stripping pipeline"
teardown

# ---------------------------------------------------------------------------
group "R6: the ip-rule allowlist accepts what iproute2 actually prints"
# iproute2 prints the rule protocol as " proto static"; "protocol" is only the JSON
# key (ip/iprule.c: print_string(PRINT_ANY, "protocol", " proto %s", ...)). The
# allowlist carried the JSON spelling, so a rule bearing the field would have been
# rejected, resolution would have failed and ALL steering would have been lost.
# UniFi does not set FRA_PROTOCOL today, which is exactly why nothing caught it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
export IP_RULE_PROTO=1
out=$(runo list)
grep -E '^wgclt4 ' <<<"$out" | grep -q '0x6a0000/0x7e0000'
check $? "a rule printed with a trailing 'proto static' still yields its mark"
run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "...and apply steers with it rather than falling into the degraded path"
unset IP_RULE_PROTO
teardown

# ---------------------------------------------------------------------------
group "R6: a blind read of ip rule must not tear down working steering"
# resolve_mark returning nothing has two causes that look identical from inside it:
# the tunnel is really down, or UniFi was mid-reprovision when we read. A reprovision
# is the very event the watchdog exists for, so it is the most likely moment to be
# reading. With KILLSWITCH=0 — the documented recovery for a cut-off traveller — the
# old code treated a blind read as a dead tunnel and retired the marking, the connmark
# restore and the MASQUERADE, while installing no guard either. Every packet then fell
# through UniFi's catch-all to the home WAN, in the clear, until the next poll.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "baseline: with KILLSWITCH=0 the marking is installed and steering works"
# The tunnel stays UP and keeps its default route; only its ip rule is unreadable.
: > "$STDERR"
IP_HIDE_FWMARK=178.wgclt4 run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "a transient blind read leaves the existing marking in place"
db nat | grep -q -- 'MASQUERADE'
check $? "...and leaves the MASQUERADE, so return traffic still works"
grep -q 'transient read' "$STDERR"
check $? "...and says so, rather than announcing a WAN leak that did not happen"
# Now the tunnel is genuinely unusable: interface DOWN and no rule. KILLSWITCH=0 asked
# for "stop steering me", and steering into a table with no route is still steering.
: > "$STDERR"
IP_IFACE_DOWN=wgclt4 IP_HIDE_FWMARK=178.wgclt4 run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
[ $? -ne 0 ]
check $? "a genuinely down tunnel with KILLSWITCH=0 does retire the marking"
teardown

# ---------------------------------------------------------------------------
group "R6: permanent failure states must not flood the journal for ever"
# Three round-5 states are permanent by design: a WGSRV typo, a non-VPN VPN_IFACE, and
# an unresolvable tunnel. Each printed a six-to-ten line explanation, and the watchdog
# calls apply every WATCH_INTERVAL for ever — roughly 40,000 journal records a day,
# each also forking `logger`. The harm is not disk. `status` signs off by telling the
# operator to read `journalctl -t vpn-pbr | tail -40`, and those forty lines become
# five copies of one paragraph with the interesting line already scrolled away: the
# tool's own output defeats the tool's own diagnostic advice.
#
# A once-per-process flag cannot fix this, because cmd_watch runs each apply in a
# SUBSHELL. The suppression has to live in the state file, which is what is asserted
# here: the second apply is a separate PROCESS and must still stay quiet.
# NOTE THE VPN_PBR_FROM_WATCHDOG=1 ON EVERY APPLY BELOW. Suppression deliberately
# applies ONLY to the unattended service loop — a human at a terminal must never be
# met with silence — so a test that drove this with a plain `apply` would be testing
# the wrong caller. See the "IT MUST NEVER REACH A HUMAN" note above warn_changed().
wapply() { VPN_PBR_FROM_WATCHDOG=1 run apply; }
setup
conf 'WGSRV="wgsrv1 tlprt9"' 'VPN_IFACE=wgclt4'
: > "$STDERR"
wapply
wapply
wapply
[ "$(grep -c 'do not exist yet' "$STDERR")" = 1 ]
check $? "the missing-interface explanation is printed once, not once per watchdog pass"
# ...but a CHANGE of condition must speak up again. Suppression is not a mute button.
conf 'WGSRV="wgsrv1 tlprt8"' 'VPN_IFACE=wgclt4'
wapply
[ "$(grep -c 'do not exist yet' "$STDERR")" = 2 ]
check $? "...and a different missing interface is reported afresh"
# ...and recovery must reset it, so a recurrence after health is never swallowed.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
wapply
conf 'WGSRV="wgsrv1 tlprt9"' 'VPN_IFACE=wgclt4'
wapply
[ "$(grep -c 'do not exist yet' "$STDERR")" = 3 ]
check $? "...and a fault that recurs after a healthy apply is reported again"
# THE HUMAN IS NEVER SUPPRESSED. The state file is shared between the service and the
# operator's shell, so the service's first pass burned the key — and from then on a
# traveller typing `vpn-pbr apply` to find out why they had no internet got a command
# that printed absolutely nothing and exited 1.
: > "$STDERR"
run apply
grep -q 'do not exist yet' "$STDERR"
check $? "a HUMAN apply always gets the full explanation, however often it was logged"
[ -s "$STDERR" ]
check $? "...so the command is never silent about the reason it just failed"
teardown

# ---------------------------------------------------------------------------
group "R6: an already-installed WAN leak must not report HEALTHY"
# cmd_apply refuses to BUILD a leak through a non-VPN interface, which guards the
# future and does nothing about the past. A gateway already applied with VPN_IFACE=eth8
# — by an older release, or by hand-editing the config — has a complete, self-consistent
# rule set that NATs the traveller out of the home WAN. healthy() asked only "does the
# live firewall match the plan", so the answer was yes, for ever: status said HEALTHY,
# the watchdog never called apply, and the refusal that would have explained the
# problem was therefore never reached. The one state the guard was written to prevent
# was the one state in which it could not speak.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=eth8' 'ALLOW_NON_VPN_IFACE=1'
run apply
db nat | grep -q -- '-o eth8'
check $? "baseline: with the override on, the eth8 rules really are installed"
# Now withdraw the override, exactly as an upgrade to this version does.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=eth8'
out=$(runo status 2>/dev/null)
grep -q 'NOT HEALTHY' <<<"$out"
check $? "the pre-existing leak is reported NOT HEALTHY, not certified as fine"
teardown

# ---------------------------------------------------------------------------
group "R6: CANDIDATE_RE is an interlock, so it is validated like one"
# It began as a display filter and became the single test standing between the operator
# and routing their traffic out of the WAN. It is overridable from the config file, and
# widening it to reveal an unrecognised tunnel is a documented thing to do.
#
# Empty is the dangerous direction: `grep -qE ""` matches EVERY string, so an empty
# pattern does not weaken the interlock, it INVERTS it — every interface passes,
# including eth8, and the result reports healthy.
setup
conf 'WGSRV=wgsrv1' 'CANDIDATE_RE='
out=$("$SCRIPT" use eth8 </dev/null 2>&1); rc=$?
[ "$rc" -ne 0 ]
check $? "an empty CANDIDATE_RE does not turn eth8 into an acceptable tunnel"
grep -q 'CANDIDATE_RE is unsafe' <<<"$out"
check $? "...and the operator is told their pattern was rejected, not silently ignored"
# Malformed fails the other way: grep exits 2 (cannot answer) on every call, which
# vpn_iface_sane reads as a refusal, so the gateway never comes up at all.
conf 'WGSRV=wgsrv1' 'CANDIDATE_RE=^(wgclt[0-9]+$'
out=$("$SCRIPT" use wgclt4 </dev/null 2>&1); rc=$?
[ "$rc" -eq 0 ]
check $? "a malformed CANDIDATE_RE falls back rather than disabling the tool for ever"
# A pattern that is valid and compiles but matches the WAN is the subtlest of the three.
conf 'WGSRV=wgsrv1' 'CANDIDATE_RE=.*'
out=$("$SCRIPT" use eth8 </dev/null 2>&1); rc=$?
[ "$rc" -ne 0 ]
check $? "a valid-but-permissive CANDIDATE_RE is rejected because it matches eth8"
teardown

# ---------------------------------------------------------------------------
group "R6: status must not claim 'failing closed' when it is failing wide open"
# The degraded branch asserted "traffic is failing closed" unconditionally. Two of the
# degraded states are the exact opposite, and one is where the recovery ladder sends a
# cut-off traveller. Telling somebody abroad they are failing closed while they browse
# from their home address is the worst sentence this tool could print: it is the one
# claim they cannot check themselves, so they stop looking.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1'
run apply                                  # wgclt5's table holds only a blackhole route
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "with the kill switch on, status says failing closed — and the guard is there"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt5' 'KILLSWITCH=0'
run apply
out=$(runo status 2>/dev/null)
grep -q 'NOT protected' <<<"$out"
check $? "with the kill switch off, status says the traffic is NOT protected"
grep -q 'failing CLOSED' <<<"$out"
[ $? -ne 0 ]
check $? "...and does not also claim it is failing closed"
teardown

# ---------------------------------------------------------------------------
group "R6: UNIFI_FAILCLOSED_BIT adopts UniFi's routing-layer blackhole"
# UniFi marks everything it policy-routes with bit 16 set (0x6b0000/0x7f0000 where the
# tunnel rule matches only 0x6a0000/0x7e0000), and exactly one rule reads that bit:
#     32765:  from all fwmark 0x10000/0x10000 lookup 251.blackhole
# Our mark leaves it clear, so a dropped tunnel sends our traffic past 32765 to the WAN
# catch-all. Setting the option adds UniFi's blackhole underneath our FORWARD guard.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "default: the mark is exactly what UniFi's tunnel rule requires, no more"
teardown

setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'UNIFI_FAILCLOSED_BIT=1'
run apply
db mangle | grep -q -- '--set-xmark 0x6b0000/0x7f0000'
check $? "enabled: bit 16 is set in the mark AND the mask is widened to match"
# Widening the mask is not cosmetic. A mask that excludes bit 16 tells netfilter not to
# touch that bit, so setting it in the value alone would be silently discarded — the
# config would say one thing and the wire would carry another.
db mangle | grep -q -- 'CONNMARK --save-mark --nfmask 0x7f0000 --ctmask 0x7f0000'
check $? "...and the connmark save carries the wider mask, so the bit survives"
db mangle | grep -q -- 'CONNMARK --restore-mark --nfmask 0x7f0000 --ctmask 0x7f0000'
check $? "...as does the restore, or locally generated replies would lose it"
db nat | grep -q -- '--mark 0x6b0000/0x7f0000'
check $? "...and the MASQUERADE matches the mark we actually write"
# Masking our value back down to UniFi's tunnel field must still select the tunnel —
# otherwise the option would fail closed by breaking the steering rather than by
# protecting it.
out=$(runo status 2>/dev/null); grep -q 'fail-closed bit   : 1' <<<"$out"
check $? "...and status reports the setting, since it changes every packet"
teardown

# ---------------------------------------------------------------------------
group "R7: suppression must re-arm without needing a fully successful apply"
# clear_warned() used to be the ONLY way back, and it was reachable only from the two
# code paths that require `missing` to be empty. So on a gateway with a permanently
# absent WGSRV name — the tool's own advertised "wgsrv1 tlprt0", once Teleport is
# switched off — no apply could ever reach it, every warned_* key latched for the life
# of a state file that survives reboots and `uninstall`, and a tunnel dropping,
# recovering and dropping again was announced exactly ONCE, for ever.
setup
conf 'WGSRV="wgsrv1 tlprt9"' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1'
VPN_PBR_FROM_WATCHDOG=1 run apply          # missing interface: can never "fully succeed"
: > "$STDERR"
IP_HIDE_FWMARK=178.wgclt4 IP_IFACE_DOWN=wgclt4 VPN_PBR_FROM_WATCHDOG=1 run apply
grep -q 'no UniFi routing policy found' "$STDERR"
check $? "the tunnel dropping is reported the first time"
VPN_PBR_FROM_WATCHDOG=1 run apply          # tunnel back: resolution succeeds again
: > "$STDERR"
IP_HIDE_FWMARK=178.wgclt4 IP_IFACE_DOWN=wgclt4 VPN_PBR_FROM_WATCHDOG=1 run apply
grep -q 'no UniFi routing policy found' "$STDERR"
check $? "...and reported AGAIN after it recovers and drops a second time"
teardown

# ---------------------------------------------------------------------------
group "R7: a degraded pass must not log 'already correct' every 30s, for ever"
# With a WGSRV name that never appears, healthy() fails every pass, so cmd_apply runs
# every pass, the rules are converged so the plan is empty — and the fast path logged
# "already correct ... nothing to do" unconditionally. That is the very flood the
# suppression was added to stop, and it asserted the gateway was correct two lines
# before reporting failure.
setup
conf 'WGSRV="wgsrv1 tlprt9"' 'VPN_IFACE=wgclt4'
VPN_PBR_FROM_WATCHDOG=1 run apply
: > "$STDERR"
VPN_PBR_FROM_WATCHDOG=1 run apply
VPN_PBR_FROM_WATCHDOG=1 run apply
! grep -q 'already correct' "$STDERR"
check $? "a converged-but-degraded pass stays silent instead of claiming to be correct"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$STDERR"
run apply
grep -q 'already correct' "$STDERR"
check $? "...while a genuinely correct gateway still says so"
teardown

# ---------------------------------------------------------------------------
group "R7: status must not report a leak when it merely could not read the firewall"
# load_snapshot returning non-zero means "I could not read it", which this codebase
# insists elsewhere is not the same as "it is empty". Folding the two together made
# status announce a WAN leak, in the strongest words the tool owns, to an operator
# whose gateway was failing perfectly closed — and during a UniFi firewall reload,
# which is exactly when someone would be running status.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1'   # blackhole table -> degraded
run apply
out=$(STUB_SAVE_FAIL=all runo status 2>/dev/null)
grep -q 'could not be read' <<<"$out"
check $? "an unreadable firewall is reported as unknown, not as a leak"
! grep -q 'NOT protected' <<<"$out"
check $? "...and status does NOT claim the traffic is unprotected"
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "...while a readable firewall with the guard present still says failing closed"
teardown

# ---------------------------------------------------------------------------
group "R7: KILLSWITCH is validated, because 'true' used to mean OFF"
# Every boolean is tested with [ "$X" = 1 ], so KILLSWITCH=true installed NO guard —
# and because the guard was then absent from the DESIRED set as well as the firewall,
# healthy() was satisfied and status printed HEALTHY over an unprotected gateway.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=true'
run apply
db filter | grep -q 'DROP'
check $? "KILLSWITCH=true resolves to 1 (fail closed) rather than silently to 0"
out=$(runo status 2>/dev/null)
grep -q 'REJECTED SETTING' <<<"$out"
check $? "...and status names the setting it had to substitute"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
run apply
! db filter | grep -q 'DROP'
check $? "...while an explicit KILLSWITCH=0 is still honoured exactly"
teardown

# ---------------------------------------------------------------------------
group "R7: CANDIDATE_RE must not be allowed to match NOTHING"
# Rejecting eth8/br0/lo proves a pattern is not too WIDE. Nothing in that proves it is
# not too NARROW — and a match-nothing pattern passes it perfectly while producing the
# total outage the validator's own comment claims to prevent, because vpn_iface_sane()
# then refuses every interface and no apply can ever succeed.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'CANDIDATE_RE=^zzznope[0-9]+$'
out=$(runo status 2>/dev/null)
grep -q 'REJECTED SETTING' <<<"$out"
check $? "a pattern that cannot match the operator's own VPN_IFACE is rejected"
run apply
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "...and the fallback pattern lets the gateway come up instead of refusing for ever"
teardown

# ---------------------------------------------------------------------------
group "R7: the config validators must not flood the journal either"
# cmd_watch calls reload_config on EVERY pass, and reload_config runs both validators.
# Unguarded, a bad value printed its explanation every WATCH_INTERVAL for ever — the
# same harm R6 fixed for the apply paths, reintroduced one layer down in the config.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'WATCH_INTERVAL=5' 'CANDIDATE_RE=.*'
: > "$STDERR"
( VPN_PBR_FROM_WATCHDOG=1 "$SCRIPT" watch >>"$STDERR" 2>&1 & echo $! > "$WORK/wpid" )
sleep 13
kill "$(cat "$WORK/wpid")" 2>/dev/null; wait 2>/dev/null
[ "$(grep -c 'CANDIDATE_RE is unsafe' "$STDERR")" = 1 ]
check $? "an unsafe CANDIDATE_RE is explained once, not once per watchdog pass"
# Suppressing it is only safe because `status` still reports it on demand.
out=$(runo status 2>/dev/null)
grep -q 'REJECTED SETTING  : CANDIDATE_RE' <<<"$out"
check $? "...and status still reports it in full, so nothing is actually hidden"
teardown

# ---------------------------------------------------------------------------
group "R7: 'transient' is a claim about time, so it expires"
# tunnel_unusable() asks whether the interface is up and has a route; it never asks
# whether the fwmark rule can be READ, and those come apart permanently (UniFi
# publishing a rule shape the allowlist refuses). The unbounded preserve then held the
# old marking for ever — and with UNIFI_FAILCLOSED_BIT=1 that marking carries bit 16,
# so every packet was blackholed by UniFi's rule 32765, in a state neither KILLSWITCH=0
# nor turning the option back off could undo, because neither path was being reached.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0' 'UNIFI_FAILCLOSED_BIT=1' \
     'VPN_PBR_RESOLVE_FAIL_BUDGET=2'
run apply
db mangle | grep -q -- '--set-xmark 0x6b0000/0x7f0000'
check $? "baseline: the fail-closed bit is installed and steering works"
# The interface stays UP with a route; only its policy is permanently unreadable.
VPN_PBR_RESOLVE_FAIL_BUDGET=2 IP_HIDE_FWMARK=178.wgclt4 run apply
db mangle | grep -q -- '--set-xmark 0x6b0000/0x7f0000'
check $? "within the budget, a blind read still preserves the marking"
: > "$STDERR"
for _ in 1 2 3; do VPN_PBR_RESOLVE_FAIL_BUDGET=2 IP_HIDE_FWMARK=178.wgclt4 run apply; done
! db mangle | grep -q -- '--set-xmark 0x6b0000/0x7f0000'
check $? "past the budget it is retired, so bit 16 cannot hold a blackhole open for ever"
teardown

# ---------------------------------------------------------------------------
group "R7: --explain must name the mask the command it describes actually carries"
# The CONNMARK-restore explanation interpolated the CONSTANT UniFi policy mask while
# out_spec() emits $MASK. They were equal until UNIFI_FAILCLOSED_BIT made them differ
# on the default path, so the paragraph contradicted the command eight lines below it —
# in the one output mode whose entire purpose is teaching the operator what runs.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'UNIFI_FAILCLOSED_BIT=1'
out=$(runo --explain apply 2>/dev/null)
grep -q 'masked to 0x7f0000' <<<"$out"
check $? "the explanation names 0x7f0000 when that is what the rule will carry"
! grep -qE '^# .*masked to 0x7e0000' <<<"$out"
check $? "...and does not simultaneously assert the old constant"
teardown

# ---------------------------------------------------------------------------
group "R7b: the past-the-budget explanation must not itself become the flood"
# The bounded-preserve fix added a warn block on a branch that is, by definition,
# reached on EVERY pass once the budget is spent — reintroducing the exact flood the
# whole warn_changed mechanism exists to prevent, inside the fix for a different bug.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0' 'VPN_PBR_RESOLVE_FAIL_BUDGET=1'
run apply
: > "$STDERR"
for _ in 1 2 3 4; do
    VPN_PBR_RESOLVE_FAIL_BUDGET=1 IP_HIDE_FWMARK=178.wgclt4 \
        VPN_PBR_FROM_WATCHDOG=1 run apply
done
[ "$(grep -c 'no longer treated as' "$STDERR")" = 1 ]
check $? "the 'policy unreadable' explanation is said once, not once per pass"
teardown

# ---------------------------------------------------------------------------
group "R7b: a fresh install must not be told to run a command that cannot work"
# The no-watchdog branch is tested BEFORE the no-tunnel branch, so it has to answer for
# the no-tunnel case itself. It said "run apply" unconditionally — and on the fresh
# install it explicitly names, `apply` dies with "no outbound VPN selected". The very
# first instruction the tool gives a new install was one that fails.
setup
# STUB_SVC_INACTIVE is what actually reaches the no-watchdog branch: without it the
# systemctl stub answers `active`, and this assertion was satisfied by the no-tunnel
# branch further down — passing for a different reason than its own comment claimed.
conf 'WGSRV=wgsrv1'                       # no VPN_IFACE
out=$(STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
grep -q 'vpn-pbr use <iface>' <<<"$out"
check $? "with no tunnel selected, status points at list/use rather than apply"
! grep -qE "Run 'vpn-pbr apply' now" <<<"$out"
check $? "...and does not name apply, which would fail immediately"
teardown

# The branch above is only reachable when the unit is NOT running, which is the state of
# every fresh install between deploy.sh and `install`. The systemctl stub used to answer
# `active` unconditionally, so this branch shipped untested for several rounds.
setup
conf 'WGSRV=wgsrv1'
out=$(STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
grep -q 'vpn-pbr use <iface>' <<<"$out"
check $? "with no watchdog AND no tunnel, status names list/use, not apply"
! grep -q "Run 'vpn-pbr apply' now" <<<"$out"
check $? "...and still does not name the command that would fail"
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
out=$(STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
grep -q "Run 'vpn-pbr apply' now" <<<"$out"
check $? "...but a configured gateway with no watchdog is told to apply, which works"
teardown

# ---------------------------------------------------------------------------
group "R7b: deploy.sh must distinguish 'nothing to restart' from 'the remote failed'"
# deploy.sh runs under `set -euo pipefail` and its remote block deliberately exits 10
# to report "no running watchdog was restarted". Two things can go wrong: `set -e` can
# abort before the closing banner (so the operator never sees their instructions), and
# treating every non-zero status as the deliberate 10 makes a real SSH failure print
# the reassuring "deployed" banner and exit 0 — with the config never seeded.
# Structure-only: the remote half needs a gateway, so this pins the control flow.
setup
flow() {   # <restarted 0|1> <transport rc>
    local restarted=$1 rc=$2
    ( set -euo pipefail
      rsh() { if [ "$rc" != 0 ]; then cat >/dev/null; return "$rc"; fi; RESTARTED_IN=$restarted sh -s; }
      RESTART_RC=0
      rsh 'sh -s' <<'REMOTE' || RESTART_RC=$?
set -u
RESTARTED=${RESTARTED_IN:-0}
[ "$RESTARTED" = 1 ] && exit 0
exit 10
REMOTE
      if [ "$RESTART_RC" != 0 ] && [ "$RESTART_RC" != 10 ]; then
          echo "BANNER=incomplete rc=$RESTART_RC"; exit "$RESTART_RC"
      fi
      if [ "$RESTART_RC" = 0 ]; then echo "BANNER=upgrade-done"; else echo "BANNER=cautious"; fi
      echo "end-of-script" )
}
out=$(flow 1 0); rc=$?
grep -q 'end-of-script' <<<"$out" && grep -q 'BANNER=upgrade-done' <<<"$out" && [ "$rc" = 0 ]
check $? "watchdog restarted: reaches the end and says 'you are done'"
out=$(flow 0 0); rc=$?
grep -q 'end-of-script' <<<"$out" && grep -q 'BANNER=cautious' <<<"$out" && [ "$rc" = 0 ]
check $? "nothing to restart (exit 10): set -e does not abort, banner turns cautious"
out=$(flow 1 255); rc=$?
grep -q 'BANNER=incomplete rc=255' <<<"$out" && [ "$rc" = 255 ]
check $? "a genuine ssh failure is reported as INCOMPLETE and exits non-zero"
! grep -q 'end-of-script' <<<"$out"
check $? "...and the first-time instructions are NOT printed over a failed deploy"
# Negative control: without the guard, set -e kills the script before any banner.
out=$( ( set -euo pipefail
         rsh() { sh -s; }
         rsh 'sh -s' <<'REMOTE'
set -u
exit 10
REMOTE
         echo "end-of-script" ) 2>&1 )
! grep -q 'end-of-script' <<<"$out"
check $? "negative control: without '|| RESTART_RC=\$?', set -e aborts before the banner"
# THE FLOW ABOVE IS A MODEL, SO TIE IT TO THE REAL FILE. Everything above tests a copy
# of deploy.sh's control flow, which proves the pattern is sound and would notice
# nothing at all if deploy.sh itself were reverted. These two assertions are the link:
# they fail the moment the real script stops capturing the status or stops
# distinguishing its own exit 10 from a transport failure.
DEPLOY="$HERE/../deploy.sh"
grep -q 'RESTART_RC=\$?' "$DEPLOY"
check $? "deploy.sh really does capture the remote status instead of letting set -e abort"
grep -q '"\$RESTART_RC" != 10' "$DEPLOY"
check $? "...and really does distinguish its own 'nothing to restart' from a failure"
# The two greps above pass on a deploy.sh whose guard body has been gutted, so they do
# not on their own catch the regression this group exists for. Pin the parts that make
# the guard DO something: the non-zero exit, and the distinct code for a failed restart.
grep -q 'exit "\$RESTART_RC"' "$DEPLOY"
check $? "...and exits non-zero on a transport failure rather than falling through"
grep -q 'exit 11' "$DEPLOY"
check $? "...and reports a FAILED restart with a code of its own, not 'nothing to do'"
# AND THAT CODE HAS TO REACH THE CALLER. The warning block tells a human the gateway may
# have no watchdog and no leak guard, and then the script used to run off the end and
# return 0 — byte-identical, to `&&` chains, Makefiles and CI, to a perfect deploy.
grep -q 'exit "\$FINAL_RC"' "$DEPLOY"
check $? "...and exits with that verdict rather than the status of the last cat"
# Model the three exit statuses the header now documents.
dflow() {   # <remote rc> -> prints banner tag, exits the deploy's status
    ( set -euo pipefail
      RESTART_RC=$1
      FINAL_RC=0
      if [ "$RESTART_RC" != 0 ] && [ "$RESTART_RC" != 10 ] && [ "$RESTART_RC" != 11 ]; then
          echo "BANNER=incomplete"; exit "$RESTART_RC"
      fi
      if [ "$RESTART_RC" = 11 ]; then FINAL_RC=11; echo "BANNER=restart-failed"
      elif [ "$RESTART_RC" = 0 ]; then echo "BANNER=upgrade-done"
      else echo "BANNER=cautious"; fi
      exit "$FINAL_RC" )
}
dflow 0  >/dev/null; [ $? = 0 ]
check $? "exit 0 when the watchdog was restarted onto the new code"
dflow 10 >/dev/null; [ $? = 0 ]
check $? "exit 0 when there was simply no watchdog to restart"
dflow 11 >/dev/null; [ $? = 11 ]
check $? "exit 11 when the restart FAILED — a caller can tell, not just a human"
dflow 255 >/dev/null; [ $? = 255 ]
check $? "exit 255 when the remote step never completed at all"
teardown

# ---------------------------------------------------------------------------
group "R7b: the steering probe must give the right ANSWER, not just print a label"
# `ip route get` had no stub branch at all, so it answered nothing and the suite could
# only assert that status PRINTS its two probes. Those probes are the tool's only
# evidence that the mark it installs actually moves a packet — the measurement that
# tests the hypothesis the whole project rests on — so "it printed a label" was not
# nearly enough. The stub now walks the rule list the way net/core/fib_rules.c does:
#     if ((rule->mark ^ flowi_mark) & rule->mark_mask)  -> this rule does NOT match
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(runo status 2>/dev/null)
grep -q 'output path): .*dev wgclt4' <<<"$out"
check $? "the output-path probe names the chosen tunnel"
grep -q 'input path): .*dev wgclt4' <<<"$out"
check $? "the forwarded-path probe — the one that matters — names it too"
grep -q 'input path): .*from 192.168.5.2' <<<"$out"
check $? "...built from a source address that is really on wgsrv1"
teardown

# ---------------------------------------------------------------------------
group "R7b: the fail-closed bit changes the outcome ONLY when the tunnel rule is gone"
# This is the entire argument for UNIFI_FAILCLOSED_BIT, checked mechanically rather
# than asserted in prose. UniFi withdraws a tunnel's ip rules when its client is
# disabled — observed on the real gateway — and that is what makes the blackhole rule
# at priority 32765 reachable at all.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'UNIFI_FAILCLOSED_BIT=1'
run apply
out=$(runo status 2>/dev/null)
grep -q 'input path): .*dev wgclt4' <<<"$out"
check $? "with the bit ON, steering is unaffected: the rule's own mask hides bit 16"
teardown
# Now withdraw the tunnel's rule, exactly as disabling the client in the UI does.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'output path): .*dev eth8' <<<"$out"
check $? "without the bit, a withdrawn tunnel rule sends traffic out the WAN — the leak"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6b0000/0x7f0000'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
! grep -q 'output path): .*dev eth8' <<<"$out"
check $? "...while with the bit it is blackholed instead: fail closed at the routing layer"
teardown

# ---------------------------------------------------------------------------
group "R8: the forwarded probe must be a different question from the output probe"
# The two-probe design exists because UniFi's `iif <iface> goto <prio>` rules skip a
# tunnel's own fwmark rule for traffic that ARRIVED on that tunnel (anti-loop). The
# output-path probe cannot see them, so a tool that only asked that question could
# report healthy steering for a path that does not steer. The stub parsed `iif` and
# then ignored it, which made the "forwarded" assertion a restatement of the output
# one — green, and proving nothing.
setup
# Traffic from wgsrv1 matches no goto rule, so it reaches wgclt4's fwmark rule.
out=$(runo status 2>/dev/null; true)
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(runo status 2>/dev/null)
grep -q 'input path): .*dev wgclt4' <<<"$out"
check $? "from wgsrv1 the forwarded probe reaches the tunnel (no goto rule matches)"
teardown
# ...but traffic arriving ON wgclt4 is skipped past wgclt4's own rule by the goto, and
# falls through to the WAN. That asymmetry is the thing the probe exists to expose.
setup
conf 'WGSRV=wgclt4' 'VPN_IFACE=wgclt4'
run apply
out=$(runo status 2>/dev/null)
grep -q 'input path): .*dev eth8' <<<"$out"
check $? "from wgclt4 the goto rule skips its own fwmark rule — a different answer"
! grep -q 'input path): .*dev wgclt4' <<<"$out"
check $? "...so the forwarded probe is genuinely not a copy of the output-path one"
teardown

# ---------------------------------------------------------------------------
group "R8: a down tunnel's blackhole table is refused, not silently routed"
# UniFi leaves a disabled client's table holding only `blackhole default` (177.wgclt5
# in the fixtures). The walk omitted that rule entirely, so the stub answered "out the
# WAN" where the device would drop — the stub disagreeing with its own rule fixture.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0xa0000/0x7e0000'
run apply
out=$(runo status 2>/dev/null)
grep -q 'NO ROUTE' <<<"$out"
check $? "a mark selecting a blackholed table is reported as dropped, not as steering"
! grep -q 'needs an address on' <<<"$out"
check $? "...and not misreported as 'could not be tested', which sends you hunting"
teardown

# ---------------------------------------------------------------------------
group "R8: 'the guard IS installed' must mean in force, not merely present"
# guard_installed() answers the one question an operator abroad cannot check for
# themselves — is my traffic being dropped, or is it escaping to the WAN? The first
# version grepped the filter snapshot for "-j VPNPBR_FWD_" and stopped there, which is
# precisely the mistake hook_present()'s displacement walk exists to prevent. UniFi
# reprovisions, prepends its own chain to FORWARD, our jump slides to position 2 below
# a chain that ACCEPTs forwarded traffic: the jump is still THERE, so a presence grep
# says yes, while not one packet reaches it. status then prints "failing CLOSED" over a
# live leak — the worst sentence this tool can produce, in the state it exists for.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1'   # blackholed table -> degraded
run apply
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "precondition: with the guard at position 1, status says failing closed"
# Now displace it, exactly as a UniFi reprovision does.
iptables -t filter -I FORWARD 1 -j UBIOS_FORWARD_IN_USER
out=$(runo status 2>/dev/null)
! grep -q 'failing CLOSED' <<<"$out"
check $? "a DISPLACED guard must not be reported as failing closed"
grep -q 'NOT protected' <<<"$out"
check $? "...it is reported as unprotected, which is what a displaced guard means"
teardown

# ---------------------------------------------------------------------------
group "R8: every status branch that names a command must name one that works"
# Two branches share the assumption that a tunnel has been selected, and the fix for the
# first was applied only where the report pointed. `clear` succeeds with VPN_IFACE empty
# and latches disabled=1, and the disabled branch is tested BEFORE the no-watchdog one —
# so a fresh install that ran `clear` was handed `vpn-pbr apply`, which dies immediately
# with "no outbound VPN selected". Found by mutation testing: reverting the fix left the
# suite entirely green, which is the definition of a fix without a test.
setup
conf 'WGSRV=wgsrv1'                       # no tunnel chosen yet
run clear                                 # succeeds, and latches disabled=1
out=$(runo status 2>/dev/null)
grep -q 'NOT APPLIED' <<<"$out"
check $? "precondition: status takes the disabled branch"
grep -q 'vpn-pbr use <iface>' <<<"$out"
check $? "with no tunnel selected, the disabled branch points at list/use"
! grep -q "Run 'vpn-pbr apply' to re-engage" <<<"$out"
check $? "...and does not name apply, which would fail immediately"
# ...while a configured gateway is still told the thing that works.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run clear
out=$(runo status 2>/dev/null)
grep -q "Run 'vpn-pbr apply' to re-engage" <<<"$out"
check $? "...but a configured gateway is told to apply, which does re-engage it"
teardown

# ---------------------------------------------------------------------------
group "R8: the service line must be one line, and must not flatten 'failed'"
# `systemctl is-active` WRITES the state to stdout and ALSO exits non-zero when the unit
# is not active, so `$(... || echo inactive)` captured BOTH and printf rendered the
# status line broken across two lines — on the fresh install the surrounding fix targets.
# It also relabelled every non-active state "inactive", throwing away "failed", which is
# the single most diagnostic word systemd can return here.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
out=$(STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
# ASSERT THE WHOLE printf LANDS ON ONE LINE. Grepping for the state alone is not
# enough and this test learned it the hard way: with the bug, $svc is two lines, printf
# emits "service : inactive" and then "inactive (unit ...)", and a grep for either half
# still matches. Requiring the state and the unit field TOGETHER is what detects the
# split — the first version of this assertion survived the mutation that reintroduced it.
grep -q 'service           : inactive (unit' <<<"$out"
check $? "the whole service line renders on ONE line, state and unit together"
[ "$(grep -c 'unit MISSING' <<<"$out")" = 1 ]
check $? "...and the unit field is emitted once, not once per line of a split value"
# The state systemd actually reported must survive to the operator verbatim.
out=$(STUB_SVC_STATE=failed STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
grep -q 'service           : failed (unit' <<<"$out"
check $? "a unit that CRASHED is reported as 'failed', not flattened to 'inactive'"
teardown

# ---------------------------------------------------------------------------
group "R9: EVERY configured server interface must be guarded, not just the first"
# There is one guard jump per WGSRV name, and the order-aware walk added in R8 returned
# as soon as it reached the FIRST of them — which is the presence-grep mistake it
# replaced, moved one level in. A foreign rule wedged BETWEEN two jumps leaves the
# second interface's traffic hitting that rule before its guard, while status reports
# "failing CLOSED". Found by self-review when the round's own lenses died on quota.
setup
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1'   # blackholed -> degraded
run apply
[ "$(db filter | awk '$1 == "FORWARD"' | grep -c 'VPNPBR_FWD_')" = 2 ]
check $? "precondition: one guard jump per inbound server interface"
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "precondition: with both jumps on top, status says failing closed"
# Wedge a foreign ACCEPT BETWEEN the two jumps. The first interface is still guarded;
# the second is not, which is the whole point.
iptables -t filter -I FORWARD 2 -j UBIOS_FORWARD_IN_USER
out=$(runo status 2>/dev/null)
! grep -q 'failing CLOSED' <<<"$out"
check $? "a foreign rule between the jumps is noticed, not skipped past"
grep -q 'NOT protected' <<<"$out"
check $? "...and reported as unprotected, because one server interface now is"
teardown

# ---------------------------------------------------------------------------
group "R9: a LARGE firewall must not make every read appear to fail"
# The worst defect this project has had, and the one hardest to see in testing, because
# the variable is SIZE. snap_dump did `printf '%s\n' "$raw" | grep -q '^:'`. grep -q
# exits the instant it matches, and ":INPUT ACCEPT" is line 2 — so on a dump larger than
# the 64 KiB pipe buffer printf takes SIGPIPE and dies 141, `set -o pipefail` makes the
# whole pipeline 141, and the `|| return 1` fires on a PERFECTLY GOOD dump. snap_dump
# then reports failure, load_snapshot refuses, and cmd_apply returns before installing
# anything: no marking, no NAT, and no leak guard, on every pass, for ever — on exactly
# the large real-world firewalls this tool is for.
#
# Every fixture in this suite is a few hundred bytes, which is why nine review rounds
# and 350 assertions never came near the threshold. STUB_SAVE_BLOAT pads the dump to
# ~160 KB; the assertions below are the ordinary ones, and they are what fail.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
STUB_SAVE_BLOAT=1 run apply; rc=$?
[ "$rc" -eq 0 ]
check $? "apply SUCCEEDS against a 160 KB firewall dump"
db mangle | grep -q -- '--set-xmark 0x6a0000/0x7e0000'
check $? "...and the marking really is installed, not merely reported"
db filter | grep -q 'DROP'
check $? "...and so is the leak guard, which is the thing that was silently lost"
: > "$STDERR"
STUB_SAVE_BLOAT=1 run apply
! grep -q 'could not read the current IPv4 firewall' "$STDERR"
check $? "...and a good large dump is not reported as unreadable"
# Convergence has to survive the size too: a second apply must still emit nothing.
: > "$CALLS_Q"
STUB_SAVE_BLOAT=1 run apply
[ ! -s "$CALLS_Q" ]
check $? "...and a second apply against the same large dump emits ZERO commands"
# status must agree, since its guard claim is what an operator abroad relies on.
out=$(STUB_SAVE_BLOAT=1 runo status 2>/dev/null)
grep -q 'HEALTHY — live rules match' <<<"$out"
check $? "...and status reports HEALTHY rather than a phantom unreadable firewall"
teardown

# ---------------------------------------------------------------------------
group "R9: status must not contradict itself within one screen"
# Two neighbouring sections each drew a conclusion from evidence they had not checked,
# and in both cases the reassuring claim was printed AFTER the alarming one — so the
# last thing an operator read was the wrong thing.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
# (a) The counters section asserted "there is no IPv4 leak guard" from a snapshot it
# never checked it could read. iptables-save has no -w and fails while UniFi reloads.
out=$(STUB_SAVE_FAIL=filter runo status 2>/dev/null)
! grep -q 'there is no IPv4 leak guard' <<<"$out"
check $? "an unreadable firewall is not reported as an absent leak guard"
grep -q 'counters unavailable' <<<"$out"
check $? "...it is reported as unreadable, with the remedy"
# ...and a genuinely absent guard is still reported as absent.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
run apply
out=$(runo status 2>/dev/null)
grep -q 'there is no IPv4 leak guard' <<<"$out"
check $? "...while a guard that really is absent is still called absent"
teardown
# (b) A REFUSED forwarded probe fell back to the output-path answer, printing a green
# OK three lines after correctly reporting that traffic is being dropped.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0xa0000/0x7e0000'   # blackholed table
run apply
out=$(runo status 2>/dev/null)
grep -q 'NO ROUTE' <<<"$out"
check $? "a refused forwarded lookup is reported as NO ROUTE"
! grep -qE '^  OK — a marked' <<<"$out"
check $? "...and is NOT followed by a green OK borrowed from the output path"
grep -q 'NOT OK — the forwarded lookup was REFUSED' <<<"$out"
check $? "...the verdict says the forwarded path failed, in its own words"
teardown

# ---------------------------------------------------------------------------
group "R9: assert the VERDICT, not just the probe line it is derived from"
# Three groups added in the last two rounds assert on status's steering probes, and
# every one of them greps the RAW LINE the stub emitted. Not one touched the sentence
# underneath — the sentence that is the actual output of the tool's reasoning, and the
# only part an operator acts on. The suite stayed fully green with "OK — routed out
# <tunnel>" hardwired on, and equally green with "this is a leak" hardwired on.
#
# It also hid a real defect: the verdict was decided by `grep -qw "$VPN_IFACE"` against
# the whole answer, and UniFi names its tables <id>.<iface>, so `wgclt4` matched inside
# `table 178.wgclt4`. An answer of `dev eth8 table 178.wgclt4` — the mark selecting the
# tunnel's TABLE while the packet leaves by the WAN — was reported as steering correctly.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(runo status 2>/dev/null)
grep -q 'OK — a marked forwarded packet is routed out wgclt4' <<<"$out"
check $? "a healthy tunnel produces the OK verdict, in those words"
teardown
# The tunnel's rule is withdrawn (a disabled client), so the mark selects nothing and
# the packet leaves by the WAN. The verdict must say leak, not OK.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'MISMATCH' <<<"$out"
check $? "a mark that no longer selects the tunnel produces MISMATCH, not OK"
# NOT "and says the word leak". That is what this assertion demanded until a real
# gateway showed the claim was false in this very state: with KILLSWITCH=1 the guard is
# installed, so the misrouted packets are DROPPED, not leaked — the device's own DROP
# counter went 51 -> 508 while status called it a leak. The verdict must still be
# asserted (that is this group's whole point); it must be the TRUE verdict. The
# genuinely-leaking case is asserted in the R14 group, with KILLSWITCH=0.
grep -q 'failing CLOSED, not leaking' <<<"$out"
check $? "...and names the true outcome: dropped, because the guard is installed"
! grep -q 'this is a leak' <<<"$out"
check $? "...and does not call a fail-closed state a leak"
! grep -q 'OK — a marked' <<<"$out"
check $? "...and does not also print the OK verdict"
teardown
# THE TABLE-NAME TRAP, pinned directly: an answer whose table is named after the tunnel
# but whose egress device is the WAN must NOT read as success.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
dev=$(runo status 2>/dev/null | sed -n 's/.*input path): //p' | head -n1)
printf '%s' "$dev" | grep -q 'dev wgclt4'
check $? "precondition: the probe answer names both the device and the table"
# route_dev must read the dev field, not any word on the line.
out=$(runo status 2>/dev/null)
grep -q 'table 178.wgclt4' <<<"$out"
check $? "precondition: the table name contains the interface name"
grep -q 'OK — a marked forwarded packet is routed out wgclt4' <<<"$out"
check $? "...and the verdict is reached from the dev field, which agrees here"
teardown

# ---------------------------------------------------------------------------
group "R9: the verdict must read the dev field, not any word on the line"
# UniFi names its routing tables <id>.<iface>, and `.` is a non-word character, so
# `grep -w wgclt4` matched inside `table 178.wgclt4`. The verdict therefore proved only
# that the mark selected the tunnel's TABLE — never that the packet leaves by the
# tunnel. The shape that separates them is a stale table: UniFi's rule still points at
# 178.wgclt4 while that table's default currently leaves by eth8, which happens after a
# tunnel flap. Because the table is named after the interface, the wrong test agrees
# with the right one in every other case, which is why it survived nine rounds.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(IP_TABLE_DEV=178.wgclt4:eth8 runo status 2>/dev/null)
grep -q 'table 178.wgclt4' <<<"$out"
check $? "precondition: the answer still names the tunnel's table"
grep -q 'dev eth8' <<<"$out"
check $? "precondition: ...while the packet actually leaves by the WAN"
grep -q 'MISMATCH' <<<"$out"
check $? "the verdict is MISMATCH — it reads the dev field, not the table name"
! grep -q 'OK — a marked' <<<"$out"
check $? "...and does not report success from a table name that merely looks right"
teardown

# ---------------------------------------------------------------------------
group "R9: fixture fidelity — the stubs must not emit what the device never emits"
# Two fixture defects that no assertion would have caught, both of the class where a
# wrong stub lets a real defect hide or manufactures a fact to assert on.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=tunovpnc2'
run apply
out=$(runo status 2>/dev/null)
grep -q 'via 10.100.0.1' <<<"$out"
check $? "the OpenVPN default carries its gateway, as the route fixture says it does"
teardown
setup
# NOT applied, deliberately: `systemctl is-active --quiet` is only evaluated in the
# elif chain, which a HEALTHY gateway never reaches — so a test that applied first
# never exercised the call at all and passed for the wrong reason. Real systemd prints
# nothing for --quiet; a stub that prints anyway injects a line the device never
# produces, straight into the operator's status output.
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
out=$(STUB_SVC_INACTIVE=1 runo status 2>/dev/null)
grep -q 'the watchdog is NOT running' <<<"$out"
check $? "precondition: the --quiet probe is actually reached on this path"
! grep -qx '[[:space:]]*inactive[[:space:]]*' <<<"$out"
check $? "no bare 'inactive' line leaks into status from the --quiet probe"
teardown

# ---------------------------------------------------------------------------
group "R10: list must say WHY a tunnel is demoted, not just that it is"
# Found on the operator's real gateway. Their live config carried a CANDIDATE_RE seeded
# from an older config.example — '^(wgclt|ovpnc|ovpn|tun|vti)[0-9]+$', which predates the
# built-in gaining `tunovpnc` — and deploy.sh never overwrites an existing config, so it
# survived every upgrade. `tunovpnc2`, a working OpenVPN client with its own routing
# policy and fwmark, was listed as "not a VPN client": a statement that is simply false,
# with no hint that the operator's own config was the cause.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' "CANDIDATE_RE='^(wgclt|ovpnc|ovpn|tun|vti)[0-9]+\$'"
out=$(runo list 2>/dev/null)
grep -q 'tunovpnc2' <<<"$out"
check $? "the hidden tunnel is still shown — the safety net itself works"
grep -qE 'tunovpnc2.*EXCLUDED BY YOUR CANDIDATE_RE' <<<"$out"
check $? "...and is labelled as excluded by the operator's pattern, not 'not a VPN client'"
grep -q "sed -i '/^CANDIDATE_RE=/d'" <<<"$out"
check $? "...with the exact command that fixes it"
# The WAN must still be called what it is: it matches no VPN pattern at all.
grep -qE 'eth8.*not a VPN client' <<<"$out"
check $? "...while the WAN is still plainly labelled 'not a VPN client'"
teardown
# With the built-in pattern, tunovpnc2 belongs in the FIRST table and no advice is due.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
out=$(runo list 2>/dev/null)
grep -qE '^tunovpnc2 .*yes' <<<"$out"
check $? "with the built-in pattern the OpenVPN client is a first-class candidate"
! grep -q 'EXCLUDED BY YOUR CANDIDATE_RE' <<<"$out"
check $? "...and no exclusion advice is printed when nothing is excluded"
teardown

# ---------------------------------------------------------------------------
group "R10: an --explain caption must never sit above someone else's commands"
# Found on the real gateway, the first time --explain --force ran there. The NAT heading
# printed unconditionally, ahead of the test that decides whether to emit anything — so
# on a gateway whose NAT rule was already correct, the caption "=== NAT — your MASQUERADE
# command" was followed by a dozen -D/-F/-X commands that are retire_stale's teardown.
# README section 4 tells the operator this preview IS the script that runs, and
# --explain exists purely to teach them what each block does, so a caption over the
# wrong commands is worse than none: it is believed.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply                                   # converge, so the NAT rule already matches
out=$(runo --explain apply 2>/dev/null; runo --explain --force apply 2>/dev/null)
# Whatever follows the NAT caption must be a NAT command, never a teardown.
after=$(sed -n '/=== NAT — your MASQUERADE command, unchanged/,$p' <<<"$out" |
        grep -v '^#' | head -n1)
if [ -n "$after" ]; then printf '%s' "$after" | grep -q -- '-t nat'; else false; fi
check $? "the NAT caption is followed by a NAT command, not by the teardown"
grep -q '=== REMOVING THE PREVIOUS COPY' <<<"$out"
check $? "the teardown has a caption of its own"
# And on a converged gateway with no --force, the caption says so rather than lying.
out2=$(runo --explain apply 2>/dev/null)
if grep -q '=== NAT' <<<"$out2"; then grep -q 'already present and correct' <<<"$out2"; else true; fi
check $? "...and when nothing is emitted for NAT, the preview says exactly that"
teardown

# ---------------------------------------------------------------------------
group "R10: --force must rebuild the NAT rule too"
# --force is documented as "rebuild the rules even if they already look correct". The
# NAT rule was the one thing it did not cover, because its comparison lives outside
# sync_chain, where FORCE is honoured. An operator using --force to repair a suspect
# firewall got every chain rebuilt and this rule silently left alone.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$CALLS_Q"
run apply                                   # no force: converged, so nothing at all
[ ! -s "$CALLS_Q" ]
check $? "precondition: a converged apply emits nothing"
: > "$CALLS_Q"
run --force apply
grep -q -- '-t nat -I POSTROUTING 1 .*MASQUERADE' "$CALLS_Q"
check $? "--force re-emits the MASQUERADE rule"
grep -q -- '-t nat -D POSTROUTING .*MASQUERADE' "$CALLS_Q"
check $? "...deleting the old copy first, so a rebuild cannot duplicate it"
# The rebuild must leave exactly one NAT rule, not two.
[ "$(db nat | grep -c 'MASQUERADE')" = 1 ]
check $? "...and the gateway still has exactly one MASQUERADE rule afterwards"
teardown

# ---------------------------------------------------------------------------
group "R10: --explain must describe THIS run, not what the code usually does"
# On the operator's gateway the preview said "ADDED: -d 224.0.0.0/4, so LAN service
# discovery keeps working" while the rules printed immediately below it contained no
# such exemption: their BYPASS_NETS came from an older config.example that predated it,
# and deploy.sh never overwrites an existing config. The prose described the built-in
# default rather than the running configuration. A reader checks the prose against the
# commands, so a claim that contradicts them is worse than no claim.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BYPASS_NETS="192.168.0.0/16 10.0.0.0/8 172.16.0.0/12"'
out=$(runo --explain apply 2>/dev/null)
! grep -q 'ADDED: -d 224.0.0.0/4' <<<"$out"
check $? "with no multicast in BYPASS_NETS, the preview does not claim it was added"
grep -q 'no 224.0.0.0/4' <<<"$out"
check $? "...it says so, and warns that discovery will not work over the tunnel"
! grep -q -- '-d 224.0.0.0/4 -j RETURN' <<<"$out"
check $? "...and the commands really do lack the exemption, as the prose now says"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'      # built-in BYPASS_NETS includes multicast
out=$(runo --explain apply 2>/dev/null)
grep -q 'ADDED: -d 224.0.0.0/4' <<<"$out"
check $? "with the default, the preview does claim it — because it is true"
grep -q -- '-d 224.0.0.0/4 -j RETURN' <<<"$out"
check $? "...and the exemption is genuinely in the commands"
teardown

# ---------------------------------------------------------------------------
group "R11: recovery that needs no rule changes must still be RECORDED"
# Found on the operator's gateway minutes after the kill switch was tested for real.
#
# cmd_apply is the only thing that clears `degraded`, refreshes applied_mark and re-arms
# the warn_changed keys — and cmd_watch calls cmd_apply only when healthy() is FALSE.
# With KILLSWITCH=1 the marking is PRESERVED through an outage, so the moment the tunnel
# returns the live rules already match, healthy() is true, and cmd_apply is never called
# again. Every one of those keys stays as the outage left it, for ever.
#
# The visible symptom was `status` printing HEALTHY directly above "degraded=1" and an
# empty mark. The real damage is that warned_unresolved still holds the first outage's
# signature, so a SECOND drop of the same tunnel is never explained at all.
#
# THIS MUST BE DRIVEN THROUGH THE LIVE WATCHDOG. The round-7 group asserting "a fault
# that recurs after a healthy apply is reported again" drives cmd_apply directly, and
# passed throughout — the defect lives entirely in the gate between cmd_watch and
# cmd_apply, so a test that bypasses the gate cannot see it. That is the lesson worth
# more than the fix.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0' 'WATCH_INTERVAL=5'
run apply
"$SCRIPT" watch </dev/null >"$WORK/wlog" 2>&1 &
WPID=$!
sleep 7
[ "$(state_of degraded)" = 0 ] && [ -n "$(state_of applied_mark)" ]
check $? "precondition: a healthy watchdog has clean state"
# Drop the tunnel: UniFi withdraws its rule and the interface goes down.
echo 178.wgclt4 > "$STUBSTATE/hide_fwmark"; echo wgclt4 > "$STUBSTATE/iface_down"
sleep 11
[ "$(state_of degraded)" = 1 ]
check $? "the outage is recorded as degraded"
[ "$(grep -c 'no UniFi routing policy found' "$WORK/wlog")" -ge 1 ]
check $? "...and explained in the log"
# The tunnel returns. Nothing needs installing, because the marking was preserved.
rm -f "$STUBSTATE/hide_fwmark" "$STUBSTATE/iface_down"
sleep 11
[ "$(state_of degraded)" = 0 ]
check $? "recovery clears degraded even though no rule changed"
[ -n "$(state_of applied_mark)" ]
check $? "...and refreshes the mark, so status cannot contradict itself"
[ -z "$(state_of warned_unresolved)" ]
check $? "...and re-arms the suppression key"
# The same tunnel drops again. This must be explained afresh.
: > "$WORK/wlog"
echo 178.wgclt4 > "$STUBSTATE/hide_fwmark"; echo wgclt4 > "$STUBSTATE/iface_down"
sleep 11
[ "$(grep -c 'no UniFi routing policy found' "$WORK/wlog")" -ge 1 ]
check $? "a SECOND outage of the same tunnel is reported, not swallowed"
kill "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null
teardown

# ---------------------------------------------------------------------------
group "R10: the guard check must ask about COVERAGE, not count jumps"
# The round-9 fix required every configured server interface to be guarded, and
# implemented that by COUNTING guard jumps and comparing against the number of WGSRV
# names. Nothing enforces one-jump-per-name: two jumps for wgsrv1 and none for tlprt0
# counts as two, so an interface with no guard at all was certified, and status printed
# "failing CLOSED" over it. Two jumps for one name is not exotic — an A/B swap has both
# slots hooked for a moment, and the preserve path can leave an older one behind.
setup
conf 'WGSRV="wgsrv1 tlprt0"' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "precondition: with both interfaces guarded, status says failing closed"
# Now: delete tlprt0's jump and duplicate wgsrv1's, keeping the COUNT at two.
DB="$STUBSTATE/iptables_rules_filter"
grep -v 'FORWARD -i tlprt0' "$DB" > "$DB.t" && mv "$DB.t" "$DB"
awk '$1=="FORWARD" && /wgsrv1/ {print; print; next} {print}' "$DB" > "$DB.t" && mv "$DB.t" "$DB"
[ "$(awk '$1=="FORWARD"' "$DB" | grep -c 'VPNPBR_FWD_')" = 2 ]
check $? "precondition: the jump COUNT still matches the number of WGSRV names"
out=$(runo status 2>/dev/null)
! grep -q 'failing CLOSED' <<<"$out"
check $? "an unguarded interface is not masked by a duplicate jump for another"
grep -q 'NOT protected' <<<"$out"
check $? "...and it is reported as unprotected, because one interface is"
teardown

# ---------------------------------------------------------------------------
group "R10: the dump integrity check must actually check for chain declarations"
# `$(printf '\n')` inside a case pattern expands to the EMPTY STRING — command
# substitution strips trailing newlines — so the pattern degenerated from "a line
# beginning with ':'" to "contains a colon anywhere". It failed OPEN: still rejecting
# empty output, but accepting iptables-save's own timestamped header alone, a truncated
# dump, or an error message on stdout. Acting on a partial view is how a chain gets
# flushed. $'\n' is a quoting form, not a subprocess.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
: > "$STDERR"
# A dump that exits 0 and contains colons but NO chain declaration line.
STUB_SAVE_HEADER_ONLY=1 run apply
grep -q 'could not read the current IPv4 firewall' "$STDERR"
check $? "a colon-bearing dump with no chain declarations is rejected"
: > "$STDERR"
run apply
! grep -q 'could not read the current IPv4 firewall' "$STDERR"
check $? "...while a real dump is still accepted"
teardown

# ---------------------------------------------------------------------------
group "R10: three claims that must not be made from evidence we do not have"
# All three fixes below were made in response to the round-10 review and then SURVIVED
# mutation testing — the suite stayed green with each one reverted. A fix without a test
# is a fix that will be undone by the next person who tidies the code, so these exist to
# make each one load-bearing.

# (a) The final `else` branch asserted "rules missing or stale" without checking that
# the firewall could be read — while the counters section three lines below correctly
# reported it as unreadable. Two answers to one question, on one screen.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply                                    # degraded=0, so the else branch is reachable
out=$(STUB_SAVE_FAIL=all runo status 2>/dev/null)
grep -q 'UNKNOWN — the firewall could not be read' <<<"$out"
check $? "an unreadable firewall is reported as UNKNOWN, not as missing rules"
! grep -q 'rules missing or stale' <<<"$out"
check $? "...and the contradictory claim is not printed alongside it"
teardown

# (b) An empty WGSRV cannot express any intent. HOOK_MATCHES is built by looping over
# it, so with no names the loop yields one EMPTY match and the guard is hooked into
# FORWARD unconditionally — catching ALL forwarded traffic. retire_stale then removes it
# in the same pass, so the gateway oscillates between over-guarded and unguarded.
setup
conf 'WGSRV=' 'VPN_IFACE=wgclt4'
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "an empty WGSRV is refused rather than silently building a catch-all guard"
grep -q 'WGSRV is empty' "$STDERR"
check $? "...and the refusal names the setting to fix"
! db filter | grep -q 'VPNPBR_FWD'
check $? "...and nothing was installed"
teardown

# (c) The IPv6 "no leak guard" line was gated on the IPv4 read succeeding, so a failure
# to read ip6tables produced a confident claim about IPv6 absence — the same
# false-absence claim its IPv4 sibling three lines above was rewritten to stop making.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1'
run apply
out=$(STUB_SAVE_FAIL6=1 runo status 2>/dev/null)
! grep -q 'there is no IPv6 leak guard' <<<"$out"
check $? "an unreadable IPv6 firewall is not reported as an absent IPv6 guard"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1'
run apply
# ...and a guard that really is absent is still reported.
iptables -t filter -D FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD6_A 2>/dev/null
ip6tables -t filter -F VPNPBR_FWD6_A 2>/dev/null
ip6tables -t filter -X VPNPBR_FWD6_A 2>/dev/null
ip6tables -t filter -D FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD6_A 2>/dev/null
out=$(runo status 2>/dev/null)
grep -q 'there is no IPv6 leak guard' <<<"$out"
check $? "...while a genuinely missing IPv6 guard is still called missing"
teardown

# ---------------------------------------------------------------------------
group "R11: the steering probe must not sign off with OK when nothing is marked"
# Observed on the real gateway during the escape-hatch test. `clear` had removed every
# rule; status correctly said NOT APPLIED, named the remedy, and reported "(VPNPBR_PRE
# not installed — nothing is being marked)" — and then the LAST line on the screen was
# "OK — a marked forwarded packet is routed out wgclt4".
#
# The probe was not lying: `ip route get ... mark X` answers "if a packet carried this
# mark, where would it go?", which is a fact about UniFi's routing and true either way.
# But nothing was carrying the mark, and the last line is the one that is believed —
# the same reason deploy.sh no longer prints "deployed" above "DEPLOY INCOMPLETE".
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(runo status 2>/dev/null)
grep -q 'OK — a marked forwarded packet is routed out wgclt4' <<<"$out"
check $? "with the marking installed, the OK verdict is printed"
! grep -q 'nothing is being marked right now' <<<"$out"
check $? "...and no hypothetical caveat is added"
# Now remove everything, exactly as the escape hatch does.
run clear
out=$(runo status 2>/dev/null)
grep -q 'nothing is being marked right now' <<<"$out"
check $? "with nothing installed, the section says so BEFORE printing any answer"
! grep -q 'OK — a marked' <<<"$out"
check $? "...and does not sign off with a bare OK"
grep -q 'no traffic of yours is being steered' <<<"$out"
check $? "...it states plainly that nothing is being steered"
# The routing fact itself is still reported, because it is still useful for diagnosis.
grep -q 'WOULD route a marked' <<<"$out"
check $? "...while still answering what UniFi would do, which is why the probe exists"
teardown

# ---------------------------------------------------------------------------
group "R11: unreadable is not absent — the fourth time, inside the fix for the third"
# The round-10 fix stopped status signing off with OK when nothing was being marked. It
# decided "nothing is being marked" by taking a snapshot and looking for the chain — so
# a snapshot that could not be READ produced a confident claim that the marking chain
# was ABSENT, as the last line on the screen, during a UniFi firewall reload. That is
# the same "unreadable is not absent" error this file had already fixed three times, made
# inside the fix that was itself correcting a claim from insufficient evidence.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4'
run apply
out=$(STUB_SAVE_FAIL=all runo status 2>/dev/null)
! grep -q 'nothing is being marked right now' <<<"$out"
check $? "an unreadable firewall is not reported as an absent marking chain"
grep -q 'could not be read' <<<"$out"
check $? "...it is reported as unreadable"
! grep -q 'OK — a marked' <<<"$out"
check $? "...and no OK verdict is printed from a snapshot we could not read"
teardown

# ---------------------------------------------------------------------------
group "R11: WGSRV is split the way the rest of the file splits it"
# guard_installed's coverage set was built with `tr -s ' '`, which leaves a tab or a
# newline embedded in a name. No name then ever matched, the outstanding set never
# emptied, and status reported a permanently unguarded gateway. Everywhere else in this
# file iterates `for s in $WGSRV`; one splitting rule, not two.
setup
conf 'WGSRV="wgsrv1	tlprt0"' 'VPN_IFACE=wgclt5' 'KILLSWITCH=1' 'BLOCK_IPV6=0'   # TAB separator
run apply
out=$(runo status 2>/dev/null)
grep -q 'failing CLOSED' <<<"$out"
check $? "a tab-separated WGSRV is guarded and reported as guarded"
teardown

# ---------------------------------------------------------------------------
group "R11: an empty WGSRV is refused quietly, not shouted every 30 seconds"
# The refusal added last round used die(), and the watchdog retries for ever, so the
# same two lines went to the journal every WATCH_INTERVAL — the flood this file has now
# fixed four times. It also only stripped spaces, so a WGSRV of a single tab passed the
# check and built the interface-less catch-all guard the check exists to stop.
setup
conf 'WGSRV="	"' 'VPN_IFACE=wgclt4'          # a single TAB
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "a whitespace-only WGSRV is refused, not just an empty string"
! db filter | grep -q 'VPNPBR_FWD'
check $? "...and no catch-all guard is installed"
: > "$STDERR"
VPN_PBR_FROM_WATCHDOG=1 run apply
VPN_PBR_FROM_WATCHDOG=1 run apply
VPN_PBR_FROM_WATCHDOG=1 run apply
[ "$(grep -c 'WGSRV is empty' "$STDERR")" = 1 ]
check $? "...and the watchdog explains it once, not once per pass"
out=$(runo status 2>/dev/null)
grep -q 'WGSRV is empty' <<<"$out"
check $? "...while status still reports it in full, which is where you would look"
teardown

# ---------------------------------------------------------------------------
group "R12: an empty WGSRV must not certify a guard that covers nothing"
# The round-11 rewrite made guard_installed ask about COVERAGE (is every configured
# interface guarded, above anything foreign?) rather than cardinality. Its own early
# return then reintroduced the cardinality bug it was written to remove: it compared
# the outstanding set against a literal "  ", but word-splitting yields ONE trailing
# space for an empty WGSRV, never two — so the refusal was dead code, the walk struck
# nothing off an already-empty set, and "every configured interface is covered" came
# out true for zero interfaces. status then told a traveller the leak guard was in
# force while nothing was guarded.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
db filter | grep -q 'VPNPBR_FWD'
check $? "a real WGSRV installs the guard (control)"
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "...blanking WGSRV is refused, leaving the live rules alone"
out=$(runo status 2>/dev/null)
! grep -q 'leak guard IS installed' <<<"$out"
check $? "...and status does NOT certify a guard from an empty coverage set"
# NOT "it warns of a leak" — that was this assertion's original form, and running the
# fix on a real gateway showed the warning was itself false: the guard was installed and
# passing millions of packets. See the R13 group at the end of this file. What must hold
# is only the negative: an empty coverage set may not be certified as covered.
grep -q 'cannot say what SHOULD be guarded' <<<"$out"
check $? "...it reports the question as unanswerable instead"
teardown

# ---------------------------------------------------------------------------
group "R12: the REFUSED and MISMATCH verdicts must read the firewall, like their sibling"
# Round 11 made the OK verdict three-way (marking live / unreadable / nothing marking)
# and stopped there. Its two neighbours in the same if/elif still spoke unconditionally
# about real traffic, so with nothing installed status announced "traffic is being
# DROPPED" and "NOT OK — ... not being routed anywhere" — i.e. failing closed — over a
# gateway whose traffic was unmarked and leaving by the WAN in the clear. `ip route get
# ... mark X` asks where a packet carrying that mark WOULD go; if nothing is marking,
# no packet of yours carries it and the answer describes a packet that does not exist.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000' 'UNIFI_FAILCLOSED_BIT=1'
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)          # nothing applied
grep -q 'REFUSED\|NO ROUTE' <<<"$out"
check $? "the refusal is still reported (control: the probe really was refused)"
! grep -q 'traffic is being DROPPED rather than steered' <<<"$out"
check $? "...but a refusal with nothing marking is NOT reported as a drop"
grep -q 'This is a leak, not a drop' <<<"$out"
check $? "...it is named as the leak it is"
grep -q 'leaving by the ordinary WAN route' <<<"$out"
check $? "...and the sign-off says where the traffic is actually going"
teardown
# The same branch, with the firewall unreadable: neither claim may be made.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000' 'UNIFI_FAILCLOSED_BIT=1'
run apply
out=$(STUB_SAVE_FAIL=all IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
! grep -q 'traffic is being DROPPED rather than steered' <<<"$out"
check $? "an unreadable firewall does not license a 'dropped' verdict"
! grep -q 'This is a leak, not a drop' <<<"$out"
check $? "...nor a 'leak' verdict — both are claims about rules we could not read"
grep -q 'could not be read\|undetermined\|UNKNOWN' <<<"$out"
check $? "...it says it cannot tell"
teardown
# MISMATCH: the mark resolves and routes somewhere other than the tunnel.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)          # nothing applied
grep -q 'MISMATCH' <<<"$out"
check $? "the mismatch is still reported (control)"
! grep -q 'Marking is\s*$\|installed but UniFi is sending it somewhere else' <<<"$out"
check $? "...without asserting marking is installed when it is not"
grep -q 'nothing is marking either' <<<"$out"
check $? "...it states that nothing is marking, which is the actionable half"
teardown

# ---------------------------------------------------------------------------
group "R12: 'no usable ip6tables' must ask the same question that gates the guard"
# The note was added so a gateway with no IPv6 netfilter would not silently get no IPv6
# guard under a HEALTHY verdict. It asked `command -v ip6tables`, while the capability
# is gated by have_ip6(), which needs ip6tables AND ip6tables-save AND a readable dump.
# A gateway with ip6tables but no ip6tables-save — the exact asymmetry recorded above
# load_snapshot as a real bug once — satisfied NEITHER branch: no guard, and not one
# word about IPv6 anywhere on the screen. Two tests for one fact, again.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1' 'KILLSWITCH=1'
rm -f "$WORK/stubs/ip6tables-save"                 # present: ip6tables. absent: its dumper.
# PATH must exclude /usr/sbin or the host's real ip6tables-save answers `command -v`.
out=$(PATH="$WORK/stubs:/usr/bin:/bin" "$SCRIPT" status 2>/dev/null)
grep -q 'no usable ip6tables' <<<"$out"
check $? "ip6tables present but ip6tables-save absent is reported, not passed over"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1' 'KILLSWITCH=1'
rm -f "$WORK/stubs/ip6tables" "$WORK/stubs/ip6tables-save"
out=$(PATH="$WORK/stubs:/usr/bin:/bin" "$SCRIPT" status 2>/dev/null)
grep -q 'no usable ip6tables' <<<"$out"
check $? "...and the both-absent case still reports it (control, unchanged)"
teardown
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1' 'KILLSWITCH=1'
run apply
out=$(runo status 2>/dev/null)
! grep -q 'no usable ip6tables' <<<"$out"
check $? "...while a gateway with both binaries says nothing of the kind"
teardown

# ---------------------------------------------------------------------------
group "R12: the wgsrv_empty warning re-arms when its own condition ends"
# Every other key in WARNED_KEYS is cleared where its condition ends; wgsrv_empty relied
# solely on the fully-successful-apply sweep. A gateway whose applies keep failing for a
# SECOND reason never reaches that sweep, so after "empty -> fixed but still failing ->
# empty again" the journal never mentioned the empty WGSRV again — on a gateway whose
# own status output tells the operator to diagnose from that journal.
setup
conf 'WGSRV=""' 'VPN_IFACE=wgclt4'
: > "$STDERR"
VPN_PBR_FROM_WATCHDOG=1 run apply                       # warns once
conf 'WGSRV=wgsrv1' 'VPN_IFACE=eth8'                    # non-empty, but apply still refuses
VPN_PBR_FROM_WATCHDOG=1 run apply
conf 'WGSRV=""' 'VPN_IFACE=wgclt4'                      # empty again
VPN_PBR_FROM_WATCHDOG=1 run apply
[ "$(grep -c 'WGSRV is empty' "$STDERR")" = 2 ]
check $? "a recurrence is explained again, without a successful apply in between"
teardown

# ---------------------------------------------------------------------------
group "R12: fixture fidelity — the stubs must model the kernel, not a summary of it"
# None of these four made a current assertion wrong. All four were traps set for the
# NEXT person: a fixture that answers differently from the device is a green test over
# a broken gateway, and the delay between laying the trap and springing it is what
# makes the class expensive.
setup
# 1. An UNRESOLVED goto is inert. `fib_rules_lookup` skips a rule whose goto target is
#    absent and carries on to the NEXT rule; the stub used to honour it as a real jump,
#    skipping the fwmark rule below it and landing on the WAN catch-all. That inverts
#    "failing closed" into "leaking" — the one distinction this tool exists to make.
conf 'WGSRV=wgclt5' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0xa0000/0x7e0000'
out=$(runo status 2>/dev/null)
! grep -q 'routed out eth8\|dev eth8' <<<"$out"
check $? "an unresolved goto does not hand the walk to the WAN catch-all"
grep -q 'NO ROUTE\|REFUSED' <<<"$out"
check $? "...the walk falls into the next rule, whose table is a blackhole"
# 2. `ip route get` prints the fields the device prints. The forwarded line carries the
#    mark and NOT src/uid; the transcript in ON-DEVICE-TEST.md is the authority.
out=$("$HERE"/stubs/ip -4 route get 1.1.1.1 mark 0x6a0000 iif wgsrv1 from 192.168.5.2 2>/dev/null)
grep -q 'mark 0x6a0000' <<<"$out"
check $? "the forwarded answer echoes the mark back, as the device does"
! grep -qE ' (src|uid) ' <<<"$out"
check $? "...and omits src/uid, which the device does not print on that path"
out=$("$HERE"/stubs/ip -4 route get 1.1.1.1 mark 0x6a0000 2>/dev/null)
grep -q 'src .* mark 0x6a0000 uid 0' <<<"$out"
check $? "the output-path answer carries src, mark and uid, as the device does"
# 3. The multipath default the `-o` folding exists for. Discovery must still find the
#    dev, which is now inside a nexthop clause rather than in the fourth field.
out=$(IP_MULTIPATH=1 runo list 2>/dev/null)
grep -qE '^wgclt4 .*178\.wgclt4 .*yes' <<<"$out"
check $? "a multipath default is folded by -o and its dev is still discovered"
teardown
# 4. systemd's exit codes: 3 = known unit, not active; 4 = no such unit.
setup
export STUB_SVC_INACTIVE=1
rm -f "$VPN_PBR_SERVICE"
"$WORK/stubs/systemctl" is-active --quiet vpn-pbr; rc=$?
[ "$rc" = 4 ]
check $? "is-active on a unit that does not exist exits 4, as real systemd does"
: > "$VPN_PBR_SERVICE"
"$WORK/stubs/systemctl" is-active --quiet vpn-pbr; rc=$?
[ "$rc" = 3 ]
check $? "...and 3 once the unit exists but is stopped"
unset STUB_SVC_INACTIVE
teardown

# ---------------------------------------------------------------------------
group "R13: an empty WGSRV must not produce a FALSE ALARM either"
# Found by running R12's own fix on the gateway. R12 stopped guard_installed() from
# CERTIFYING a guard over an empty coverage set — correct — and status then swung to the
# opposite error, announcing "traffic ... leaves by the normal WAN, in the clear, from
# your home address" ten lines above its own counters, which showed the hooked guard
# passing 2.65 million packets. It also blamed a cause that had not happened ("the guard
# was refused or removed"; the refusal deliberately removed nothing) and prescribed
# `vpn-pbr apply`, which refuses outright while WGSRV is empty — the same
# name-a-remedy-that-cannot-succeed defect round 7 removed from another branch.
#
# "I cannot certify" is not "there is no guard". This file has now made that mistake in
# BOTH directions, which is why the fix reads the live FORWARD chain instead of guessing.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply; rc=$?
[ "$rc" -ne 0 ]
check $? "control: the empty WGSRV is still refused"
db filter | grep -q 'VPNPBR_FWD'
check $? "control: and the working guard really is still installed"
out=$(runo status 2>/dev/null)
! grep -q 'leaves by the normal WAN, in the clear' <<<"$out"
check $? "status does NOT announce a WAN leak over a guard that is in force"
! grep -q 'the guard was refused or removed' <<<"$out"
check $? "...and does not blame a cause that did not happen"
grep -q 'cannot say what SHOULD be guarded' <<<"$out"
check $? "...it says the question is unanswerable, which is the honest answer"
grep -q 'What IS guarded, read from the live FORWARD chain: .*wgsrv1' <<<"$out"
check $? "...and reports what the live chain actually guards"
grep -q 'still failing CLOSED' <<<"$out"
check $? "...so the operator knows their traffic is protected right now"
grep -q 'Fix: set WGSRV in .*THEN run: vpn-pbr apply' <<<"$out"
check $? "...and the remedy named is one that can actually succeed, on ONE line"
! grep -qE '^  Your config asks for KILLSWITCH=1, so this should NOT be' <<<"$out"
check $? "...not 'run apply', which refuses while WGSRV is empty"
teardown
# The genuinely-unprotected case must still say so plainly. A FRESH setup, deliberately
# not `clear` — clear sets the disable flag, which sends status down the disabled branch
# and never reaches this text at all. (That mistake is why this comment exists.)
setup
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
VPN_PBR_FROM_WATCHDOG=1 run apply
! db filter | grep -q 'VPNPBR_FWD'
check $? "control: nothing is installed in this state"
out=$(runo status 2>/dev/null)
grep -q 'no guard is installed for any interface' <<<"$out"
check $? "with NOTHING installed and WGSRV empty, it reports the real exposure"
grep -q 'in the clear' <<<"$out"
check $? "...in as many words"
teardown
# Two smaller things the same device run exposed.
setup
conf 'WGSRV=""' 'VPN_IFACE=wgclt4'
out=$(runo status 2>/dev/null)
grep -q 'inbound server    : <none configured' <<<"$out"
check $? "an empty WGSRV states itself instead of the line silently vanishing"
grep -q 'no inbound interface is' <<<"$out"
check $? "the steering probe explains there is nothing to ask about"
! grep -q 'forwarded from <none>' <<<"$out"
check $? "...rather than printing 'forwarded from <none>', which reads as a fault"
teardown

# ---------------------------------------------------------------------------
group "R14: 'this is a leak' is a claim about the GUARD, so read the guard"
# Found on a real gateway with MARK_OVERRIDE pinned and the tunnel disabled — the state
# the corrected Phase 9 step 3b constructs. status printed "Marking is installed but
# UniFi is sending it somewhere else; this is a leak" while the counters EIGHT LINES
# ABOVE showed its own DROP going from 51 to 508 packets. Those were the packets it
# called a leak. Traffic was failing closed, exactly as designed.
#
# Mirror image of the round-13 defect: there status denied a guard that existed, here it
# denied the protection a guard was actively giving. Both assert an outcome instead of
# reading the firewall. This direction is the more dangerous of the two, because the
# obvious reaction to "you are leaking" is KILLSWITCH=0 — which removes the DROP and
# creates the real leak the message wrongly reported.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000' 'KILLSWITCH=1'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'MISMATCH' <<<"$out"
check $? "control: the routing mismatch is still reported"
db filter | grep -q 'VPNPBR_FWD'
check $? "control: the leak guard really is installed in this state"
! grep -q 'this is a leak' <<<"$out"
check $? "a mismatch with the guard installed is NOT called a leak"
grep -q 'failing CLOSED, not leaking' <<<"$out"
check $? "...it says the packets are being dropped, which is what the guard does"
grep -q 'not reaching the internet at all' <<<"$out"
check $? "...and states the actual consequence for the operator"
teardown
# With the kill switch off there is genuinely nothing stopping them, and it must say so.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000' 'KILLSWITCH=0'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'this IS a leak' <<<"$out"
check $? "with KILLSWITCH=0 the same mismatch IS named as a leak"
grep -q 'this IS a leak, in the clear, from your own address' <<<"$out"
check $? "...on one line, so the claim cannot be half-read or half-asserted"
teardown

# ---------------------------------------------------------------------------
group "R15: a guard that is PRESENT is not a guard that is REACHED"
# guarded_ifaces() was added in R13 to stop status guessing, and it was written as a
# presence grep — the precise distinction the comment above guard_installed() calls the
# worst defect this project has had. The caller then upgraded that answer to "so traffic
# on those interfaces is still failing CLOSED", which is a certification.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
out=$(runo status 2>/dev/null)
grep -q 'What IS guarded, read from the live FORWARD chain:.*wgsrv1' <<<"$out"
check $? "control: an in-force guard is still reported as guarding wgsrv1"
grep -q 'still failing CLOSED' <<<"$out"
check $? "control: ...and reported as failing closed"
teardown
# DISPLACED: a foreign rule reaches FORWARD before our jump, so nothing enters the guard.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
iptables -t filter -I FORWARD 1 -j UBIOS_FORWARD_ACCEPT
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
out=$(runo status 2>/dev/null)
! grep -q 'still failing CLOSED' <<<"$out"
check $? "a DISPLACED guard is not certified as failing closed"
grep -q 'NOT being reached' <<<"$out"
check $? "...it is reported as installed but not reached"
grep -q 'in the clear' <<<"$out"
check $? "...and the exposure is named"
teardown
# FLUSHED: the jump is in place but its chain holds no DROP, so the packet falls through.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
sl=$(db filter | grep -oE 'VPNPBR_FWD_[AB]' | head -1)
iptables -t filter -F "$sl"
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
out=$(runo status 2>/dev/null)
! grep -q 'still failing CLOSED' <<<"$out"
check $? "a FLUSHED guard chain is not certified as failing closed"
grep -q 'NOT being reached' <<<"$out"
check $? "...it is reported as installed but not reached"
teardown
# TOOTHLESS, with a DROP living further down the dump. This is the case the FLUSHED
# test above cannot reach, and the reason mutation 20 survived twice.
#
# guarded_ifaces() asks "does the chain this jump targets contain a DROP?". The loose
# form of that question was `case $snap in *"-A $tgt "*"-j DROP"*)`, which matches a
# DROP anywhere AFTER the target chain's first rule — in any chain at all. For the two
# forms to disagree, three things must be true at once:
#
#   1. the FORWARD jump into the slot chain is present and reached,
#   2. the slot chain has at least one rule (so "-A <tgt> " appears in the dump) but
#      no DROP among them, and
#   3. some OTHER chain's DROP is rendered LATER in the dump than that rule.
#
# The FLUSHED test satisfies neither 2 nor 3: an empty chain contributes no "-A" line
# at all, so the loose pattern fails to match for the same reason the scoped one does,
# and both forms agree that nothing is guarded. That agreement is why the suite stayed
# green under the mutation. Point 3 is why the fixture's own foreign DROP is not enough
# either: iptables-save renders chains in creation order, so a boot-time UniFi chain
# prints BEFORE ours and cannot satisfy "later in the dump".
#
# A half-built guard chain is not hypothetical. apply adds rules one at a time and the
# DROP is added LAST, so any interruption between the first RETURN and the final DROP
# leaves exactly this state; and UniFi recreates its own chains on every firewall
# reload, which is constantly, so its DROPs land after ours in the dump as a matter of
# routine rather than as an edge case.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
sl=$(db filter | grep -oE 'VPNPBR_FWD_[AB]' | head -1)
iptables -t filter -F "$sl"
iptables -t filter -A "$sl" -j RETURN                  # a rule, but not a DROP
iptables -t filter -N UBIOS_LATE_DROP                  # UniFi reloading, after us
iptables -t filter -A UBIOS_LATE_DROP -j DROP
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0'
run apply
out=$(runo status 2>/dev/null)
! grep -q 'still failing CLOSED' <<<"$out"
check $? "a TOOTHLESS guard chain is not certified by another chain's DROP"
grep -q 'NOT being reached' <<<"$out"
check $? "...it is reported as installed but not reached"
! grep -q "What IS guarded, read from the live FORWARD chain:.*wgsrv1" <<<"$out"
check $? "...and wgsrv1 is not listed as guarded"
teardown

# ---------------------------------------------------------------------------
group "R15: leak-vs-drop is decided by the firewall everywhere, not just in one arm"
# R14 taught the MISMATCH arm to consult the guard and its NEIGHBOURS went on asserting
# "in the clear" from nothing — the same one-arm-of-three mistake R12 made. One predicate
# now answers the question, and every verdict calls it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000' 'UNIFI_FAILCLOSED_BIT=1'
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)      # nothing installed at all
grep -q 'This is a leak, not a drop' <<<"$out"
check $? "with NO guard installed, the refusal arm names a leak"
! grep -q 'failing CLOSED' <<<"$out"
check $? "...and does not claim anything is failing closed"
teardown
# Same probe answer, but the guard IS installed and reached: it is a drop, not a leak.
# MARK_OVERRIDE is REQUIRED, not decoration: hiding the tunnel's fwmark rule also breaks
# mark DISCOVERY, and with no mark the whole steering block short-circuits at "(no mark
# resolved)" before any verdict runs. That is exactly the method error that made Phase 9
# step 3b test nothing on real hardware — repeated here while writing the test for it.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'failing CLOSED, not leaking' <<<"$out"
check $? "with the guard reached, the same mismatch is a DROP"
! grep -q 'this IS a leak' <<<"$out"
check $? "...and is not called a leak"
teardown
# KILLSWITCH=1 over a DISPLACED guard: the config's intent and the firewall's behaviour
# disagree, and only the firewall gets a vote.
#
# The two tests above cannot tell `traffic_fails_closed` from `[ "$KILLSWITCH" != 0 ]`.
# The first installs a working guard with KILLSWITCH=1, where both answer "closed"; the
# second sets KILLSWITCH=0 and installs nothing, where both answer "leaking". Reading the
# config gives the right answer in both, so both stayed green when the predicate was
# swapped back for the config check — the state that separates them is the one where the
# config asks for a guard and the guard is not working, which is precisely the state a
# leak guard exists for and therefore the one worth an assertion.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1' 'BLOCK_IPV6=0' 'MARK_OVERRIDE=0x6a0000/0x7e0000'
run apply
iptables -t filter -I FORWARD 1 -j UBIOS_FORWARD_ACCEPT    # UniFi jumps the queue
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'this IS a leak' <<<"$out"
check $? "KILLSWITCH=1 over a displaced guard is still called a leak"
! grep -q 'failing CLOSED, not leaking' <<<"$out"
check $? "...and the config's intent does not earn a fail-closed claim"
teardown

# ---------------------------------------------------------------------------
group "R15: three smaller claims that were made without evidence"
# The FORWARD guard only speaks for FORWARDED traffic. When the forwarded probe cannot
# run, the verdict describes the GATEWAY'S OWN traffic, which takes OUTPUT and never
# traverses FORWARD — so neither "failing closed" nor "this is a leak" applies to it.
setup
conf 'WGSRV=wgclt9' 'VPN_IFACE=wgclt4' 'MARK_OVERRIDE=0x6a0000/0x7e0000'   # wgclt9 has no address
run apply
out=$(IP_HIDE_FWMARK=178.wgclt4 runo status 2>/dev/null)
grep -q 'locally-generated' <<<"$out"
check $? "control: the probe fell back to the output path"
grep -q 'does not pass through' <<<"$out"
check $? "the locally-generated verdict says the guard cannot speak for it"
! grep -q 'failing CLOSED, not leaking' <<<"$out"
check $? "...and makes no fail-closed claim about the gateway's own traffic"
teardown
# A remedy must remove the exposure it was printed under. With KILLSWITCH=0, "set WGSRV
# then apply" clears the refusal and still installs no guard.
setup
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=0'
run apply
out=$(runo status 2>/dev/null)
grep -q 'KILLSWITCH=1' <<<"$out"
check $? "with KILLSWITCH=0 the remedy also names the setting that installs the guard"
teardown
# An empty WGSRV is refused on every pass, so no watchdog repair can ever arrive.
setup
conf 'WGSRV=""' 'VPN_IFACE=wgclt4' 'KILLSWITCH=1'
run apply
out=$(runo status 2>/dev/null)
grep -q 'cannot repair this' <<<"$out"
check $? "status says plainly that the watchdog cannot repair an empty WGSRV"
teardown
# BLOCK_IPV6=1, tools present, v6 table unreadable: no guard installed and — until now —
# not one word about IPv6 on the screen, under a HEALTHY verdict.
setup
conf 'WGSRV=wgsrv1' 'VPN_IFACE=wgclt4' 'BLOCK_IPV6=1' 'KILLSWITCH=1'
out=$(STUB_SAVE_FAIL6=1 runo status 2>/dev/null)
grep -qi 'ipv6' <<<"$out"
check $? "an unreadable IPv6 firewall is mentioned rather than passed over in silence"
teardown

printf '\n%s\n' "-----------------------------------------"
printf 'passed: %s   failed: %s\n' "$PASS" "$FAIL"
printf '%s\n' "not covered here (needs the gateway): real packet forwarding,"
printf '%s\n' "actual NordVPN egress, watchdog long-run behaviour."
[ "$FAIL" = 0 ]
