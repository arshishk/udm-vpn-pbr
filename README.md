# vpn-pbr

**Send traffic arriving on a UniFi gateway's WireGuard *server* out through one of its
VPN *client* tunnels.**

You run a WireGuard server on your UDM so you can reach your LAN while travelling. You
also run a UniFi VPN client (NordVPN, Mullvad, Proton, your own endpoint) so your
traffic doesn't leave from your home IP address.

UniFi won't join those two together. A Traffic Route's source has to be a network or a
client, and the peers of a WireGuard server are neither, so there's nothing to select.
There's an [open feature request](https://community.ui.com/) for exactly this. Until it
lands, this is the missing piece.

It's one bash script plus a config file. It does **not** create routing tables or ip
rules — UniFi already built those for your tunnel. All it does is put UniFi's own
firewall mark onto the traffic arriving from your WireGuard server, so UniFi's own
policy routing steers it out of the tunnel you picked.

Works with any UniFi VPN client, WireGuard or OpenVPN. NordVPN appears throughout as
the example because that's what it was built against.

---

## What you get beyond four iptables commands

* **A kill switch.** If the tunnel goes away, traffic is dropped instead of silently
  falling back to your home WAN in the clear. That failure mode looks exactly like
  success, which is why it's on by default.
* **A watchdog.** UniFi wipes custom firewall rules whenever it reprovisions. It also
  sometimes leaves your rule in place but inserts its own above it, so the rule is
  present and never reached. Both are detected and repaired.
* **Reboot persistence**, including the window after boot but before UniFi has
  published its routing policy — guarded rather than left open.
* **Mark discovery.** The fwmark is assigned by UniFi and gets renumbered when clients
  are added or removed. It's re-derived on every apply, never hard-coded.
* **`--dry-run` and `--explain`**, which print exactly what will run and why.

## Status

Written for and tested on a **UDM SE running UniFi OS 5.1.26**. On that gateway every
phase of [ON-DEVICE-TEST.md](ON-DEVICE-TEST.md) has been run and passed: a phone on
cellular showed the VPN's exit address while the LAN stayed reachable; disabling the
tunnel dropped packets rather than leaking them; the rules came back unattended after a
reboot; a foreign rule inserted above the guard was detected and repaired within one
watchdog interval.

Beyond that gateway it is untested. Other UniFi hardware and firmware versions should
work — nothing here is UDM-SE-specific — but nobody has confirmed it. The test suite
(461 assertions, no gateway required) covers the decision-making; it cannot tell you
your firmware lays out its firewall the way this one does. Run the runbook.

## Quick start

```bash
git clone https://github.com/arshishk/udm-vpn-pbr && cd udm-vpn-pbr
./deploy.sh root@192.168.1.1      # copies into /data, changes no networking
ssh root@192.168.1.1
cd /data/vpn-pbr
./vpn-pbr.sh list                 # which tunnels exist, and their marks
./vpn-pbr.sh --dry-run use wgclt4 # look before you leap
./vpn-pbr.sh use wgclt4
./vpn-pbr.sh install              # watchdog + survives reboots
./vpn-pbr.sh status
```

**Do this from home, not from abroad.** The failure this tool prevents is a leak; the
failure it could *cause* is a lockout, and you'd be the one far from the reset button.
Read [ON-DEVICE-TEST.md](ON-DEVICE-TEST.md) first — it's a phased runbook that collects
read-only evidence before it changes anything.

To remove everything: `./vpn-pbr.sh uninstall`.

---

## 1. How it works

### 1.1 Policy-based routing, briefly

A router holds *routing tables*: lists of "traffic for this destination leaves via this
interface". Most systems use one table, called `main`.

Linux can hold many at once and choose between them per-packet using **ip rules**. A
rule is a condition plus a table, for example *"if the packet carries firewall mark
`0x6a0000`, use table `178.wgclt4`"*. The route depends on policy, not only on the
destination — hence *policy-based routing*.

A **firewall mark** (`fwmark`) is a 32-bit number the kernel attaches to a packet while
it's being processed. It exists only in memory, never on the wire. It is scratch space
the firewall writes and the routing layer reads.

So steering traffic is two acts: the **firewall** writes a mark, the **routing layer**
reads it and picks a different table.

### 1.2 UniFi has already done half of it

This is the discovery the whole tool leans on. When UniFi manages a VPN client, **it
creates the routing table and the ip rule itself**:

```bash
ip rule show
#   32508:	from all fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4

ip -4 route show table all | grep 178.wgclt4
#   default dev wgclt4 table 178.wgclt4 proto VPN scope link metric 68
```

Read together: *packets marked `0x6a0000` leave via `wgclt4`*. So you don't need to
create routes, tables or rules. The entire missing piece is **putting that mark on the
packets arriving from your WireGuard server**.

Two details in that output break common assumptions:

* **The routing table is named, not numbered** (`178.wgclt4`, not `178`). Anything that
  parses a table id as an integer breaks here.
* **`/0x7e0000` is a mask** — "only these bits are mine". UniFi uses a 6-bit field
  (bits 17–22) to number its routing policies; the rest of the 32-bit word belongs to
  other features. Every mark operation in this tool carries that mask so it can't
  disturb them. That matters more than it sounds: bit 16 (`0x10000`) is UniFi's own
  blackhole selector, and an unmasked write could set or clear it as a side effect.

### 1.3 Why the mark is discovered, not configured

`0x6a0000` is assigned by UniFi, not a property of the tunnel. It changes when a policy
is added or removed, or when a tunnel reconnects into a different table. On the
development gateway, enabling three previously-disabled clients renumbered the ip rule
priorities *and* handed the new tunnels marks numerically below the ones already in
use. Nothing about those values is predictable from the interface name.

So on every apply the tool reads `ip rule` and `ip route`, finds the table whose default
route leaves via your chosen tunnel, and takes the mark from the rule selecting that
table. A hard-coded mark is a rule that silently stops matching. (`MARK_OVERRIDE` pins
it manually if you ever need that.)

### 1.4 Why NAT is also required

Your laptop's packets carry a private source address from the WireGuard server's subnet.
The VPN provider's exit server knows nothing about it and would have nowhere to send
replies. So as the packet leaves through the tunnel its source is rewritten to the
tunnel's own address — `MASQUERADE`, in `nat POSTROUTING`.

On recent firmware UniFi already installs a blanket `-o wgclt+ -j MASQUERADE`, so for
WireGuard clients this rule is redundant. It's kept anyway: it's narrower (it matches
only packets carrying our mark), the `wgclt+` wildcard doesn't cover OpenVPN clients
like `tunovpnc2`, and depending on a rule inside a chain UniFi rewrites at will isn't a
dependency worth taking. Two `MASQUERADE` rules matching the same packet are harmless —
NAT is applied once per connection.

### 1.5 Exemptions come before the mark

LAN-bound traffic from your travelling laptop is left unmarked, so it routes by `main`.
The tool builds a private chain and *appends* rules in order, so the RETURN exemptions
genuinely precede the MARK. There's no insert-position arithmetic to get wrong.

A note for anyone who has done this by hand: `iptables -I` **with no position number
defaults to position 1**, so the natural-looking sequence "insert three RETURNs, then
append the MARK" puts the MARK *above* the exemptions, and `RETURN` does not undo a mark
already written. Such a setup usually still works, because `main` is consulted at
priority 32000 — thousands of priorities above the fwmark rule — so LAN-bound packets
are routed before their mark is considered. The exemptions were being ignored, not
obeyed.

That leans on a load-bearing fact worth knowing: **`main` contains no default route** on
these gateways. Every default carries an explicit table. If `main` had a default, rule
32000 would match every internet-bound packet and policy routing could never work at all.

### 1.6 Masked CONNMARK

An unmasked `CONNMARK --restore-mark` copies the whole 32-bit saved mark onto every
locally-generated packet, including connections where the saved value is zero,
overwriting mark bits UniFi set for its own purposes. This tool passes
`--nfmask 0x7e0000 --ctmask 0x7e0000` so only UniFi's policy field is touched.

The matching `--save-mark` is defence in depth rather than load-bearing. UniFi's own
`UBIOS_WF_RESTORE_MARK` chain runs after our marking on every packet, and whatever sits
in the connection's policy field wins tunnel selection from that point on. Saving our
value at the moment we intend it means the restore reinstates *our* mark rather than
somebody else's. On current firmware UniFi also saves it for us on egress, so removing
this would probably still work — but "probably, on this firmware" is not a property to
build on.

---

## 2. The safety features

### 2.1 Kill switch (`KILLSWITCH=1`, on by default)

When a marked packet's routing table has no default route, the lookup finds nothing —
and **a rule that finds no route does not stop the search**. The kernel keeps walking
the rule list, reaches the WAN catch-all, and the traffic leaves via home broadband, in
the clear, with no error and no log line.

"The tunnel drops" is not one event, and only some versions of it leak:

| What happens | Route survives? | Outcome |
|---|---|---|
| The provider's endpoint stops answering (WireGuard client) | **Yes** | Traffic is encrypted into a tunnel nobody answers. **Black-holes, no leak.** |
| An OpenVPN client disconnects | No — the interface goes down | Route vanishes, fall-through to WAN: **leak** |
| You disable or delete the VPN client in the UI | No | Interface, table and rule all vanish: **leak** |
| UniFi's own kill switch engages | Replaced by `blackhole default` | Discarded at the routing layer. **No leak** |

WireGuard behaves differently because it's connectionless: there's no session to lose,
so the interface stays up and its default route stays in the table whether or not the
far end answers. The most likely everyday failure is the safe one. The guard exists for
the other rows — a client torn down by OpenVPN dropping, a UI change, or a reprovision.

`KILLSWITCH=1` installs a FORWARD chain that DROPs traffic from the WireGuard server
unless it's heading out the VPN interface or to a private address.

**What you keep when the tunnel drops:**

| From the travelling laptop | Result | Why |
|---|---|---|
| Reach a LAN device | **works** | `-d 192.168.0.0/16 -j RETURN` sits above the DROP |
| SSH to the gateway, the UniFi UI | **works** | Traffic *to* the gateway is INPUT; the guard is only in FORWARD |
| DNS pointed at the gateway | **works** | Same reason |
| Re-establish the WireGuard tunnel | **works** | The handshake is INPUT on UDP 51820 |
| mDNS / service discovery | **works** | `224.0.0.0/4` is exempt |
| Browse the internet | **blocked** | The point — it would otherwise leave via your home WAN |

The structural reason you can't lock yourself out of the gateway: the guard lives in
**FORWARD**, which by definition only sees traffic routed *through* the gateway.
Anything addressed to the gateway itself takes INPUT and is untouched by every rule this
tool installs. The one way to break LAN access is a LAN on a subnet outside
`BYPASS_NETS` — all of RFC1918 is covered, so this only bites if you use public address
space internally.

**`KILLSWITCH=0` is the recovery lever, and it removes the marking too**, whenever the
tunnel has no usable routing policy. Removing only the DROP would leave every packet
still marked into a blackholed table and silently discarded — you'd have turned the kill
switch off, still have no internet, and nothing would say why. Falling back to the
ordinary WAN route **is a leak**, and the tool says so in as many words in the log.
"Stop dropping my traffic" can only mean "stop steering it into a hole" as well.

### 2.2 You cannot select your WAN as the outbound tunnel

`vpn-pbr use eth8` is a plausible typo, and it used to resolve perfectly — UniFi does
have a routing policy for the WAN. The "leak guard" would then be built with the WAN as
its exempt interface, every packet marked into the WAN table, and the NAT rule rewriting
the source to your home public address. One hundred per cent of your traffic leaving
from home, with `status` reporting HEALTHY.

Both `use` and `apply` now refuse an interface that doesn't match `CANDIDATE_RE`. The
check lives in `apply` too, not only in `use`, because the config file is hand-editable
and the boot hook applies it unattended — a gate guarding only the interactive path
doesn't guard the path where nobody is watching. If your VPN client genuinely has an
unrecognised name, set `ALLOW_NON_VPN_IFACE=1`; it is deliberately *not* overridable
with `--force`, because a per-invocation flag shouldn't authorise a state that persists
across every future reboot.

### 2.3 IPv6 guard (`BLOCK_IPV6=1`, on by default)

Every marking rule here is `iptables`, which is IPv4 only. IPv6 has its own tables and
its own default route, so if your tunnel hands out IPv6 addresses that traffic bypasses
this entire mechanism. If your WireGuard server is IPv4-only this is a no-op; if it
isn't, it's the difference between working and quietly leaking.

The guard mirrors the IPv4 one — exempt the VPN interface, exempt everything local, drop
only what would escape. "Local" is `BYPASS_NETS6` **plus prefixes discovered from the
gateway's own connected routes**, because your LAN's globally-routable IPv6 prefix is
delegated by your ISP and rotates. Hard-coding it would mean IPv6 LAN access silently
failing the day it changes.

### 2.4 MSS clamping (`MSS_CLAMP=1`, off by default)

Your laptop's traffic is wrapped twice: once for the tunnel to your gateway, once for
the tunnel to the VPN provider. Each wrapping shrinks the usable payload. TCP normally
discovers this by itself, but that discovery relies on ICMP messages many networks
filter — and the symptom when it fails is distinctive: SSH and small pages fine, large
transfers and some HTTPS sites hanging forever. Off by default because it alters every
TCP handshake; turn it on if you see that.

### 2.5 A watchdog, not just a boot script

There are four ways these rules disappear, and a boot script covers one:

1. **Reboot** — the whole firewall is rebuilt from UniFi's config.
2. **UniFi reloading its firewall** — any config change, WAN event or provision can
   rewrite the built-in chains and drop our jumps, with no reboot involved.
3. **The tunnel reconnecting into a different routing table** — the rules survive intact
   but the mark is now the wrong one. Nothing looks broken; traffic just stops being
   steered. This is invisible to a boot script *and* to any check that only asks "are my
   rules still there?", which is why the health check re-derives the mark and compares.
4. **Displacement** — the rule is present but UniFi inserted its own above it, so it's
   never reached. A presence check passes; the health check walks FORWARD in order.

The watchdog checks every 30 seconds and re-applies when the answer stops matching.

**The rules go in before the interfaces exist, on purpose.** The boot hook runs at
`network-online.target`, but UniFi builds the WireGuard *server* interfaces later, from
the network application. Refusing to install anything until `wgsrv1` exists means that
for up to a full watchdog interval after every boot, packets are unmarked, match UniFi's
catch-all and leave by the home WAN — no DROP, nothing logged.

The fix rests on a netfilter property worth knowing: **an interface match is a string
comparison, not a device lookup.** `iptables -A FORWARD -i nosuchdev0 -j DROP` is
accepted, matches nothing while the device is absent, and starts matching the instant it
appears. So the guard is installed for every configured name whether or not the device
exists yet, closing the boot window rather than narrowing it. A name that never appears
is a typo, so such an apply still returns failure and `status` still says NOT HEALTHY —
it just fails *closed* while it complains.

---

## 3. Persistence on a UniFi gateway

On a UDM, **`/data` is the storage you can rely on** — it survives reboots and firmware
upgrades. But `/data` is just storage; nothing there runs on its own.

The bridge is a small systemd unit called **`udm-boot`**, from
[unifi-utilities/unifi-common](https://github.com/unifi-utilities/unifi-common). It runs
every executable in `/data/on_boot.d` at each boot, sorted by name, after
`network-online.target`. `deploy.sh` tells you whether it's installed and prints the
official install command if it isn't.

```
boot
 └─ udm-boot.service  (in /etc — reinstall after firmware upgrades)
     └─ /data/on_boot.d/25-vpn-pbr.sh      (persistent)
         └─ vpn-pbr install  ->  writes /etc/systemd/system/vpn-pbr.service
             └─ vpn-pbr watch  (the watchdog, running continuously)
                 └─ reads /data/vpn-pbr/config  (persistent: your chosen tunnel)
```

Everything that must survive lives in `/data`. Everything in `/etc` is treated as
disposable and regenerated on every boot, so the design works whether or not `/etc`
survives — if it did, the reinstall is a harmless overwrite.

**`udm-boot` itself lives in `/etc`, so a firmware upgrade removes it** and reboot
persistence silently stops working. Re-run its installer after any upgrade. This failure
is the quiet kind: the hook is still present, still executable, still in the right
directory, still in the filesystem that survives — and nothing on the system tells you
no process will ever execute it. Check `systemctl is-enabled udm-boot` (that's the
question, not `is-active`: *active* means running now, *enabled* means it starts next
boot).

`network-online.target` is much earlier than "UniFi has finished converging", which is
why the hook starts a watchdog rather than a one-shot apply — it waits and retries
instead of guessing a delay.

### Testing recovery without rebooting

Rebooting to test a boot script costs every device on the network several minutes.
Three cheaper tests, in order:

**1. Does the watchdog repair damage?** Delete a hook by hand and watch it come back
within `WATCH_INTERVAL`:

```bash
# chains are realised in A/B slots — check which is live first:
iptables -t mangle -S PREROUTING | grep vpnpbr
iptables -t mangle -D PREROUTING -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_PRE_A
sleep 35 && vpn-pbr status          # expect HEALTHY, and reapplies incremented
```

**2. Does the whole boot chain work?**

```bash
vpn-pbr --dry-run simulate-reboot
vpn-pbr simulate-reboot
```

This does the three things a reboot does that matter: removes the systemd unit and stops
the watchdog, drops the firewall rules, and **leaves `/data` alone**. Then it runs the
real `/data/on_boot.d/25-vpn-pbr.sh`, so what gets tested is the chain `udm-boot` would
execute, not a paraphrase.

Keeping `/data` is the subtle part. After a real reboot the state file still claims a
mark is applied while the rules are gone — a mismatch that exists in no other situation,
and the one the health check must catch or the watchdog will sit there believing
everything is fine. `vpn-pbr clear` would not reproduce it, because it resets the state.

What `simulate-reboot` *cannot* reproduce: a real boot has UniFi rebuild its firewall and
routing tables from scratch, and nothing promises the same table — or the same mark.
That's the one thing only a real reboot settles. It's also exactly why the mark is
discovered on every apply; you can exercise that path deliberately by pinning a wrong
`MARK_OVERRIDE` and watching the watchdog correct it.

**3. Does UniFi rewriting its own firewall break us?** Force Provision the gateway from
the UI. Expect `reapplies` in `vpn-pbr status` to increment and health to return.

---

## 4. Dry-run and execute cannot drift apart

```bash
vpn-pbr --dry-run apply      # print the commands, change nothing
vpn-pbr apply                # run exactly those commands
```

A preview you can't trust is worse than no preview, because it invites you to approve
something other than what happens. Two structural properties make the modes equal by
construction rather than by careful maintenance.

**One choke point.** Every mutating command goes through `emit()`. There is exactly one
`if dry-run` in the whole program, inside it:

```bash
emit() {
    if [ "$DRYRUN" = 1 ]; then argv_str "$@"; printf '\n'; return 0; fi
    "$@"
}
```

Dry-run prints from the same argument vector `"$@"` that execute hands to the command —
there is no second rendering path to fall out of step. `argv_str` uses `printf %q`, so
output is directly pasteable, and because only commands go to stdout (all human-facing
text goes to stderr) `vpn-pbr --dry-run apply > preview.sh` gives you a runnable script.

**The command sequence never branches on a probe.** The natural way to write firewall
code is "check whether the rule is there (`-C`), add it only if missing". That idiom
*breaks* dry-run: execute mutates as it goes so a later check sees earlier effects, while
dry-run doesn't — the two modes take different branches, and the divergence appears only
on systems where some rules already exist, which is exactly when you want the preview
most. So there are **no `-C` or `-L` probes in the mutation path at all**:

| Instead of | it does |
|---|---|
| check, then insert if missing | **delete** (ignore failure), then **insert** |
| check, then create if missing | **create** (ignore failure), then **flush** |

The emitted sequence is a pure function of three inputs — the config, the discovered
mark, and the tagged rules present when the run starts — all read identically in both
modes, the third before the first mutation. One visible consequence: the preview
sometimes contains a redundant-looking command, such as flushing a chain right after
creating it. That's the price of having no probes. (Health checking *does* use `-C`;
that's fine and separate — it emits nothing and decides *whether* to apply, not *what*.)

**The one deliberate divergence** is the failure path. A preview can't know a command is
going to be refused (usually an `xtables` lock collision while UniFi reloads), so it
shows the complete successful plan. When a command actually fails, execute skips
retiring the old rules — emitting *fewer* commands, so a half-installed configuration
never leaves a FORWARD chain jumping to nothing — and emits `-F`/`-X` against the
half-built slot, which the preview doesn't contain. A failed `apply` returns non-zero and
does not log `applied:`.

**This is proven, not asserted.** The suite captures dry-run stdout and the commands the
execute run actually issues from identical starting state, and requires them
byte-identical, for `apply` and for `clear`. It also greps the script for any mutating
`iptables`/`systemctl` call that bypasses `emit()`, because the guarantee is only as good
as the choke point.

**Idempotency.** `apply` first checks whether live rules already match, and emits nothing
if so. Repeated runs converge — the delete-then-insert shape means no path appends a
second copy of anything. `--force` rebuilds anyway, for when you suspect something inside
the private chains was changed.

---

## 5. Picking your tunnel

```bash
./vpn-pbr.sh list
```

```
IFACE        STATE ADDRESS         TABLE          FWMARK               USABLE NAME / ENDPOINT
wgclt4       UP    10.5.0.10/32    178.wgclt4     0x6a0000/0x7e0000    yes    Nord US Seattle (us9876.nordvpn.com)
wgclt5       UP    10.5.0.77/32    -              -                    no     us9877.nordvpn.com
wgclt6       UP    10.5.0.6/32     179.wgclt6     0x6c0000/0x7e0000    yes    Nord Brazil (br45.nordvpn.com)
wgclt7       UP    10.5.0.99/32    002.wgclt7     0x60000/0x7e0000     yes    Nord UK London (uk1234.nordvpn.com)
wgclt8       UP    10.5.0.15/32    003.wgclt8     0x80000/0x7e0000     yes    Nord Spare (198.51.100.18:51820)
tunovpnc2    UP    10.100.0.2/24   001.tunovpnc2  0x40000/0x7e0000     yes    -

Other interfaces that have a UniFi routing policy (not named like a VPN
client). Usually your WAN — routing the tunnel there is the leak this tool
exists to prevent — but check, in case a tunnel uses a naming scheme this
tool does not recognise:
eth8         UP    203.0.113.171/24 201.eth8      0x1a0000/0x7e0000    n/a    not a VPN client
```

**Identify your tunnel by the `NAME / ENDPOINT` column** — your UniFi UI label, or the
reverse-DNS name of the endpoint, which for commercial providers encodes the country. Do
*not* identify it by interface number or tunnel address: both move when clients are
removed and re-added.

`USABLE=no` means UniFi hasn't built a usable routing policy for that tunnel — either no
Traffic Route uses it, or the client is down and its table holds only a blackhole route.
Give it any Traffic Route in the UI and it will appear.

The WAN is listed on purpose, so a tunnel with an unfamiliar name can't be hidden from
you. Selecting it is refused (§2.2).

---

## 6. Observability

* **Logs:** `journalctl -t vpn-pbr` (script events), `journalctl -u vpn-pbr` (the
  watchdog service). Every apply, failure and degraded state is logged with its reason.
* **Health:** `vpn-pbr status` prints HEALTHY / NOT HEALTHY, the discovered table and
  mark, and whether the watchdog is running.

  A NOT HEALTHY line always names *who* is going to fix it. The person reading it is
  usually abroad with no working internet, so "the watchdog re-applies within 30s" is
  either the most reassuring thing the tool can say or a straight lie that sends them to
  watch a clock. Four states, four messages: the disable flag is set (run `apply`); no
  watchdog running (run `use`, then `install`); no tunnel selected (run `list`, then
  `use`); or the watchdog is running but its last apply *failed*, so it's retrying rather
  than repairing. Only the remaining case promises an automatic repair.

  In that degraded state `status` **probes the live FORWARD chain** rather than asserting
  you're protected. Two configurations are the exact opposite of failing closed —
  `KILLSWITCH=0` installs no guard by design, and a refused non-VPN interface installs
  nothing — and the first is where the recovery ladder deliberately sends a cut-off
  traveller. So it reports which of *three* things is true: failing closed, genuinely
  unprotected, or — when UniFi is mid-reload and the firewall can't be read at all —
  that it **cannot tell**, with the by-hand check to run. An unreadable `iptables-save`
  is not an absent guard.
* **Does the mark actually steer?** `status` ends by asking the kernel directly with two
  `ip route get` probes: one for traffic the gateway originates, one for traffic
  forwarded from the WireGuard server interface. They're genuinely different rule walks,
  and the forwarded one describes your traffic. Everything else proves what was
  *installed*; this is the only part that proves it has the intended *effect*.
* **Is it doing anything?** The packet counters on the `VPNPBR_PRE_A`/`_B` chain are
  direct evidence traffic is being steered. Zero counters with a connected client means
  the mechanism is inert — a "silently achieving nothing" state that's otherwise
  invisible.
* **Is the guard earning its place?** The DROP counter in `VPNPBR_FWD_A`/`_B` counts
  leaks actually prevented.
* **Is UniFi fighting us?** `status` prints `applies / reapplies`. A steadily rising
  `reapplies` means something is repeatedly wiping the rules.

---

## 7. Tests

Run on any Linux machine — no root, no gateway:

```bash
./test/run-tests.sh          # 461 assertions
./test/show-rules.sh         # preview against a stubbed gateway, mutating nothing
```

The real script runs against stub `ip`/`iptables` commands that keep honest books: they
record adds, honour deletes and flushes, honour `-I <chain> <position>`, and answer `-C`
from what was actually added.

**The fixtures are real captures** from a UDM SE on UniFi OS 5.1.26, with public
addresses remapped onto the RFC 5737 documentation ranges. That matters more than it
sounds: an earlier version of the fixtures contained output the author *assumed* UniFi
would produce, the whole suite passed, and there was a real bug that only appeared on
hardware. Fixtures you invent test your mental model, not the system.

Covered: mark discovery per tunnel; exemptions ordered before the mark; masked CONNMARK;
masquerade using the discovered mark; kill-switch composition and ordering; IPv6
refusal; idempotency across repeated applies; tunnel switching removing the previous
tunnel's NAT; the fail-safe path where a missing policy must not tear down a working
configuration; multiple inbound server interfaces; complete teardown; input guardrails;
dry-run/execute byte-equality plus the structural check that nothing bypasses the choke
point; the "already correct, emit nothing" path; `simulate-reboot` producing post-reboot
state which the health check correctly reports as NOT HEALTHY; the watchdog loop run for
real; and displacement — a foreign rule inserted above the guard jump making the tool
report NOT HEALTHY and repair the position.

Every fix in the project carries a test that was watched to go red with the fix reverted,
because a test that has never been seen to fail is not evidence.

**Deliberately not covered:** real packet forwarding and actual VPN egress (that needs a
gateway — see [ON-DEVICE-TEST.md](ON-DEVICE-TEST.md)), and the watchdog's behaviour over
weeks of uptime (flash wear, journal growth, many reprovisions).

---

## 8. Known gaps

* **DNS may still leak, and this script does not fix it.** If your travelling laptop uses
  the gateway as its resolver, queries go to a private address, are therefore exempted,
  and the gateway resolves them over your home broadband. The *content* of your browsing
  is tunnelled; the *list of names you looked up* is visible to your home ISP's resolver
  path. The fix is at the client end: set `DNS` in your WireGuard client config to a
  public resolver reached through the tunnel, so the query itself gets marked and
  steered. This is the most likely remaining hole — decide on it deliberately.
* **`udm-boot` needs re-checking after firmware upgrades** (§3).
* **The config file is sourced as shell.** Keep multi-value settings quoted, as
  `config.example` shows.
* **Upgrading in place restarts the watchdog.** `tar -x` replaces the script with a new
  inode, so an already-running `vpn-pbr watch` would otherwise keep executing the old
  copy indefinitely — with `deploy.sh` printing success and `status` saying HEALTHY while
  the watchdog protecting you still contained the bug you just fixed. `deploy.sh` now
  detects a running service and re-runs `install`.
* **Teleport is supported but untested.** `WGSRV="wgsrv1 tlprt0"` covers it and unit
  tests confirm the rules are built correctly, but no real Teleport client has been
  through it.
* **Only tested on one gateway.** UDM SE, UniFi OS 5.1.26. See Status, above.
* **CLI only.** The subcommands are a clean seam for a small web UI on the gateway if
  anyone wants to build one.

---

## Licence

MIT. See [LICENSE](LICENSE).
