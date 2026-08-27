# Testing vpn-pbr on the real UDM SE

## Read this before you type anything

**Every phase in this document has now been run on the real gateway.** Phase 9 found two
defects that thirteen rounds of adversarial review had not, and both were in the
*reporting* layer rather than the firewall logic — the tool telling the operator something
untrue about a firewall that was behaving correctly. This document was written before any of it
had run, as a checklist; it is now also a record, and each phase says what was observed. Re-run it after a firmware upgrade —
`udm-boot` lives outside `/data` and is the one link in the chain an upgrade removes.

Until 2026-08-16 nothing in this project had ever run on the gateway. Every test ran
against *stubs* — small fake `iptables`, `ip` and `wg` programs that record what they
were asked to do. Stubs prove the script's logic is self-consistent. They cannot prove
that the real `iptables` accepts our rules, that UniFi's routing behaves the way we
assume, or that a packet actually leaves through NordVPN.

Two different bars, and it matters which one you are standing on:

| Bar | What it means | Where we are |
|---|---|---|
| **1. The code is correct** | 484 assertions pass; every rule we build parses under `iptables-translate`; fourteen adversarial review rounds, plus seven defects that only running it on the real gateway could find | **Met** |
| **2a. The idea works** | A packet from a device outside your network actually leaves via NordVPN | **MET — 2026-08-16.** A phone on cellular, connected to `wgsrv1`, showed a NordVPN exit address while the LAN stayed reachable |
| **2b. It fails safe** | ...and stops leaving at all when the tunnel drops | **MET — 2026-08-16.** `wgclt4` was disabled with a client connected: 392 packets DROPped, 26 rate-limited log entries, nothing leaked to the WAN, and the watchdog repaired itself when the tunnel returned |

Everything below exists to move you from bar 1 to bar 2.

### Do this from home, not from abroad

The failure mode this tool is built to prevent is a leak. The failure mode *the tool
itself* can cause is a lockout — and you are the person who would be 5,000 miles from
the reset button. The design tries hard to make that impossible (the guard lives in
`FORWARD`, traffic *to* the router is `INPUT`, and your LAN ranges are exempt), but
"tries hard" is not "has been observed to work". Run Phases 0–7 while you can reach
the gateway physically, or at minimum while you have a second way in that does not
depend on the WireGuard tunnel.

If you must do it remotely, read the **Recovery ladder** at the end *first*, and keep
a second SSH session open to the gateway the whole time. An already-open TCP
connection survives most rule changes; a new one may not.

---

## Phase 0 — Collect evidence, change nothing

This is the highest-value phase in the document, and it is entirely read-only.

**Why it matters.** Two independent review lenses reached the same conclusion: the
single most valuable missing artifact is a dump of your gateway's actual firewall.
Every remaining risk in this tool is of the form "we assumed UniFi does X". A
`iptables-save` from the real device settles most of them in one command. Collect it
*before* vpn-pbr has touched anything, so you also have a clean "before" picture to
diff against and to restore from.

SSH to the gateway and run:

```sh
mkdir -p /data/vpn-pbr-evidence && cd /data/vpn-pbr-evidence

# 1. Capability probes — the things the script assumes exist.
iptables --version                              > 00-versions.txt 2>&1
ip6tables --version                            >> 00-versions.txt 2>&1
command -v flock sha256sum md5sum cksum        >> 00-versions.txt 2>&1
iptables -w 5 -n -L OUTPUT >/dev/null 2>&1; echo "iptables -w supported: rc=$?" >> 00-versions.txt

# 2. The firewall, before we exist.
iptables-save  -t mangle  > 01-mangle-before.txt
iptables-save  -t filter  > 02-filter-before.txt
iptables-save  -t nat     > 03-nat-before.txt
ip6tables-save -t filter  > 04-filter6-before.txt

# 3. Routing policy — how UniFi steers traffic.
ip rule show                        > 05-iprule.txt
ip -4 -o route show table all       > 06-routes.txt
ip -6 route show table main         > 07-routes6.txt

# 4. Interfaces.
ip -o link show                     > 08-links.txt
wg show all endpoints               > 09-wg.txt 2>&1
```

Copy the whole directory off the gateway and read it. **What to look for, and why:**

**`00-versions.txt` — `iptables -w supported: rc=0`?**
`-w` makes iptables *wait* for the kernel's firewall lock instead of failing
immediately. UniFi reloads its own firewall regularly, so without `-w` an ordinary
collision makes one of our commands fail. If `rc` is not 0, stop and tell me: the
script probes for this and falls back safely, but I want to know which of the two
paths your device is on. Also confirm at least one of `sha256sum`/`md5sum`/`cksum`
exists — the convergence marker is a digest, and that is what computes it.

**`05-iprule.txt` — do any fwmark rules carry extra conditions?**
The tool finds "which mark selects the tunnel's routing table" by reading these. A
line like `32508: from all fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4` is the good
case, and it is now the *only* accepted case: the tool matches the shape
`<prio>: from all fwmark <M> lookup <T>` (plus an optional trailing `proto <p>`)
and refuses everything else.

A word on that trailing field, because it is a good illustration of why fixtures get
copied from real devices rather than typed from memory. The keyword you *type* is
`protocol` — `ip rule add … protocol static`, and `ip rule help` lists
`[ protocol PROTO ]`. The keyword iproute2 *prints* is `proto`. Upstream `ip/iprule.c`
has `print_string(PRINT_ANY, "protocol", " proto %s", …)`, where the second argument is
the key used by `ip -j rule show` (JSON) and the third is the plain-text format. The
allowlist reads plain text, so for one round it carried the spelling that could never
match — and nothing detected it, because iproute2 only prints the field when the rule's
protocol is set to something other than `RTPROT_KERNEL`, and UniFi does not set it. All
27 rules on your gateway omit it. Both spellings are accepted now, so neither a
firmware change nor an iproute2 change can take your steering out.

That is an **allowlist**, and the switch from a blocklist was a round-5 fix worth
understanding. The old code named the selectors it knew were dangerous — `iif`, `oif`,
`dport`, `sport`, `not`, `ipproto`, `tun_id` — and accepted anything else. iproute2 has
fourteen selectors, so six were silently accepted, and `to` is not hypothetical on your
device: your own captured `ip rule show` already contains five destination-scoped rules
like `32500: from all to 198.51.100.206 dport 51820 lookup 201.eth8`. A Traffic Route
scoped to a destination would publish a `to`-scoped fwmark rule, which the blocklist
adopted as if it steered everything — and then only traffic bound for that destination
would match, with the rest falling through to your home WAN while `status` read
HEALTHY. A blocklist fails *open* on anything its author did not think of, including
selectors iproute2 has not shipped yet; an allowlist fails closed.

If the allowlist leaves the tool with nothing, `apply` lands in the degraded state and
installs only the guard — which is the correct answer: fail closed and keep retrying,
rather than adopt a confident wrong mark.

**`06-routes.txt` — is the chosen tunnel's default route multipath?**
Look for `nexthop` on the tunnel's default route. Single-path is the ordinary case.

**`01-mangle-before.txt` — does UniFi mark traffic in `PREROUTING`?**

This was the one risk that could not be resolved without the device. We insert our
marking rule at `PREROUTING` position 1. `MARK` is a *non-terminal* target, so if UniFi
has its own `MARK` rule later in that chain, **the last write wins** — our mark is
silently overwritten and the traffic goes wherever UniFi decided, while every
diagnostic still reads HEALTHY. ("First match wins" is true for `ACCEPT`/`DROP`, not
for `MARK`.)

**It has now been resolved on this gateway, and the answer is: we are safe, but only
just.** Recording the reasoning, because a firmware update could change it and the
next person needs to know how the question was settled rather than only what the
answer was.

UniFi *does* mark in `PREROUTING`, after us, in a chain called
`UBIOS_PREROUTING_PBR`. Its rules look like this:

```
-A UBIOS_PREROUTING_PBR -m set --match-set UBIOS_oon_t_1_1 src \
   -m comment --comment 00000001095216670482 -j MARK --set-xmark 0x6b0000/0x7f0000
-A UBIOS_PREROUTING_PBR -m set --match-set UBIOS_oon_t_1_1 src -j RETURN
```

Every one is gated on an **ipset** — a kernel-side set of addresses, matched with
`-m set --match-set <name> src`, which is how UniFi expresses "traffic from these
VLANs". So the question is not "does UniFi mark?" but "do any of those sets contain the
WireGuard server subnet?". Dump them:

```sh
for s in $(iptables -t mangle -S UBIOS_PREROUTING_PBR | grep -o 'UBIOS_oon_t_[0-9_]*' | sort -u); do
    echo "=== $s"; ipset list "$s"
done
```

They are `list:set` sets — sets *of sets* — so each names inner `UBIOS4…`/`UBIOS6…`
sets that hold the actual addresses; dump those too. On this gateway the members are
`192.168.{1,2,10,20,30,40,50}.0/24`: the seven LAN VLANs, and **not** `192.168.5.0/24`,
which `06-routes.txt` shows is the WireGuard server subnet
(`192.168.5.0/24 dev wgsrv1 proto kernel scope link src 192.168.5.1`). The traveller's
packets match no set, hit no `-j MARK`, and our mark survives to the routing decision.

**The chain structure, confirmed on 2026-08-15 with all five VPN clients enabled.**
`mangle PREROUTING` holds exactly **one** rule:

```
-A PREROUTING -j UBIOS_PREROUTING_JUMP
```

That single fact underwrites the whole design. Inserting at position 1 — which is what
this tool does, and what your original commands did — places our marking ahead of
everything UniFi does in that table, so our mark is written first and UniFi's later
rules are the only thing that could disturb it. Below that jump:

```
UBIOS_PREROUTING_JUMP -> UBIOS_PREROUTING_PBR        (the ipset-gated -j MARK rules)
                      -> UBIOS_DNSSNIFF_PREROUTING
                      -> UBIOS_WF_PRE_JUMP -> UBIOS_WF_RESTORE_MARK
```

and the restore chain is:

```
-A UBIOS_WF_RESTORE_MARK -m connmark --mark 0x0/0x7e0000 -j RETURN
-A UBIOS_WF_RESTORE_MARK -j CONNMARK --restore-mark --nfmask 0x7e0000 --ctmask 0x7e0000
```

Note the `RETURN`: a connection with a zero policy field is left alone, so this cannot
blank a mark we just set. README §1.6 walks through what that does and does not mean for
`--save-mark`, including two earlier wrong answers and why the second was worse than the
first. Its mask is `0x7e0000`, so it never touches bit 16 — which is what makes
`UNIFI_FAILCLOSED_BIT` safe alongside UniFi's own connmark machinery.

**Re-check this after any firmware upgrade, and after adding the WireGuard subnet to a
Traffic Route in the UI** — the second is a perfectly ordinary thing to do in the UniFi
interface, and it would silently take our steering away.

**What the same dump revealed about bit 16 — and why it matters.**

UniFi's marks are `0x6b0000/0x7f0000`, ours is `0x6a0000/0x7e0000`. The difference is
one bit. Mask UniFi's value down to the field the `ip rule`s actually match on
(`/0x7e0000`) and `0x6b0000` becomes `0x6a0000` — the same tunnel selector we use. The
extra bit is bit 16 (`0x10000`), and there is exactly one rule in the whole system that
looks at it:

```
32765:  from all fwmark 0x10000/0x10000 lookup 251.blackhole
```

So bit 16 means *"this packet was deliberately policy-routed; if its table is gone,
throw it away rather than letting it out."* Every VLAN UniFi steers carries it —
including the ones it steers out of the plain WAN. Our marking does not.

That was inferred from rule shapes until it was **observed directly**. Disabling the
`wgclt4` client in the UI and re-reading `ip rule show` showed UniFi withdrawing *both*
of that tunnel's rules — the `iif wgclt4 goto` and the
`fwmark 0x6a0000/0x7e0000 lookup 178.wgclt4` — and every later rule renumbering up by
two; re-enabling restored them exactly. So when a tunnel drops:

- A packet marked `0x6b0000` (UniFi's LAN traffic) matches no tunnel rule, falls to
  `32765`, and is **blackholed**. Fail closed, at the routing layer.
- A packet marked `0x6a0000` (ours) matches no tunnel rule, falls past `32765` because
  bit 16 is clear, and reaches `32766: from all lookup 201.eth8` — **the home WAN**.

Our `FORWARD` DROP guard is what currently stops that, and it is the *only* thing
stopping it. Adopting bit 16 puts UniFi's own blackhole underneath our guard as a
second, independent layer. That is available as the `UNIFI_FAILCLOSED_BIT` setting —
see `config.example` — and is deliberately **off by default**, because it changes what
your packets carry and that is your decision, not a side effect of a bug fix.

**`02-filter-before.txt` — what sits at the top of `FORWARD`?**
Note the first few `-A FORWARD` lines. After Phase 3 you will compare against them.

---

## Phase 1 — Install the files, apply nothing

### 1a. First, check that anything runs `/data/on_boot.d` at all

Do this before deploying, because if the answer is "nothing does", then requirement 3
of this project — *survive a reboot* — is not met, and every later phase will look
perfect right up until the gateway restarts.

The chain that makes persistence work has two links, and only one of them lives in
`/data`:

1. `/data` is the only filesystem that survives a reboot or a firmware upgrade. The
   root filesystem, including `/etc/systemd/system` where service units live, is
   rebuilt from the firmware image, so a unit you install by hand is simply gone
   afterwards.
2. Therefore something outside `/data` has to run something inside it. That something
   is conventionally **`udm-boot`**, a small community systemd unit that executes every
   executable file in `/data/on_boot.d/` at each boot. Our `25-vpn-pbr.sh` hook lives
   there and re-creates the service.

Link 2 is the fragile one: it is the single piece that a firmware upgrade can remove.

```sh
ls -l /data/on_boot.d/
systemctl list-unit-files | grep -i boot
grep -rl on_boot /etc/systemd /lib/systemd /usr/lib/systemd 2>/dev/null
```

**On this gateway (UniFi OS 5.1.26, checked 2026-08-15) the directory exists and the
hook is in it, but `udm-boot.service` does not exist and nothing under any systemd
directory references `on_boot`.** The directory's ownership by `unifi-user-assets`
suggested UniFi OS might run it natively, and that turned out to be a red herring:
`systemctl cat unifi-user-assets.service` shows `ExecStart=/usr/lib/unifi-user-assets/
scripts/service/start.sh`, which is unrelated. So the hook is present, executable,
sitting in the one directory that survives a reboot — and never runs.

Install `udm-boot` before Phase 6. This fetches and executes a third-party script on
your router, which is why neither this document nor `deploy.sh` does it for you — read
it first if you would rather not take it on trust:

```sh
curl -fsL "https://raw.githubusercontent.com/unifi-utilities/unifi-common/HEAD/remote_install.sh" | /bin/bash
systemctl is-enabled udm-boot.service     # must print "enabled", not merely "active"
```

`enabled` and `active` are different claims: *active* means it is running now, *enabled*
means systemd will start it at the next boot. Only the second one is what you need.

### 1b. Deploy

```sh
# From your workstation:
cd ~/udm-vpn-pbr && ./deploy.sh <gateway-host>
```

`deploy.sh` copies `vpn-pbr.sh`, the boot hook and the example config into `/data`,
which is the only part of a UniFi gateway that survives a reboot. It does **not**
apply any rules. It also checks for `udm-boot` and prints the same warning as above if
it is missing, so 1a is a double-check rather than your only chance to notice.

Then on the gateway:

```sh
/data/vpn-pbr/vpn-pbr.sh list
```

**What you should see:** a table of interfaces. Your NordVPN clients (`wgclt*`,
`tunovpnc*`) should appear with a routing table, a fwmark, and `USABLE yes`. The
`NAME / ENDPOINT` column should show something recognisable — the label you typed in
the UniFi UI, and/or the reverse-DNS of the tunnel endpoint, which for NordVPN encodes
the country.

**Red flags:** the tunnel you want shows `USABLE no` (UniFi has no routing policy for
it — give it something to route in the UI first); or the tunnel does not appear at all
(check the "Other interfaces that have a UniFi routing policy" section below the
table, which deliberately catches naming schemes we do not recognise).

---

## Phase 2 — Preview, and actually read the preview

```sh
/data/vpn-pbr/vpn-pbr.sh use <tunnel> --dry-run | tee /tmp/preview.sh
```

`--dry-run` prints the exact commands `apply` would run and changes nothing. This is
worth reading line by line once, because it is the last cheap moment before the
firewall changes.

**Why `use --dry-run` and not `apply --dry-run`.** This phase used to run both, and
the second one always failed. `use --dry-run` deliberately does *not* write
`VPN_IFACE` to the config — it only prints `# would write VPN_IFACE=...` — and
`deploy.sh` seeds the config with `VPN_IFACE=` empty on purpose. So a following
`--dry-run apply` found no tunnel selected, exited 1, and wrote a zero-byte
`/tmp/preview.sh`; none of the five checks below could then be performed, and the
error message it printed pointed at the real, mutating `use`, which is precisely the
command this phase exists to preview first. `use --dry-run` ends by running the whole
apply in preview mode anyway, so one command gives you the complete plan.

**Check, in order:**

1. **The marking chain is built before it is hooked.** You should see a run of
   `-N VPNPBR_PRE_A`, `-A VPNPBR_PRE_A ...` lines, and only *after* them an
   `-I PREROUTING 1 ... -j VPNPBR_PRE_A`. A jump must never point at a half-built
   chain — that ordering is the fix for a leak this project has already had twice.
2. **The exemptions come before the mark.** Inside `VPNPBR_PRE_A`, every
   `-d 192.168.0.0/16 -j RETURN` (and the other private ranges) must appear *above*
   `-j MARK --set-xmark`. Otherwise LAN-bound traffic gets marked and sent down the
   VPN, and you lose access to your own network from the tunnel.
3. **The guard ends in DROP, with a LOG immediately before it.** In `VPNPBR_FWD_A`:
   exemptions, then a rate-limited `-j LOG --log-prefix vpn-pbr-leak-drop:`, then
   `-j DROP`. The LOG is your only evidence a leak was ever blocked.
4. **Each chain starts with a marker.** A line like
   `-A VPNPBR_PRE_A -m comment --comment vpnpbr:g=<12 hex>`. It has no `-j`, so it
   matches nothing and falls through; it exists so the tool can tell "this chain is
   already what I wanted" without comparing rule text against `iptables-save` output
   (which re-renders rules and made an earlier version rebuild the firewall every 30
   seconds, forever).
5. **Every command carries `-w 5`.** If it does not, the probe in Phase 0 found your
   iptables does not support it — expected, but tell me.

---

## Phase 3 — Apply, then verify convergence

```sh
/data/vpn-pbr/vpn-pbr.sh use <tunnel>          # writes the config, then applies
/data/vpn-pbr/vpn-pbr.sh status
```

**`status` must say `HEALTHY — live rules match the intended configuration`.**

Then the single most informative test in this document:

```sh
/data/vpn-pbr/vpn-pbr.sh --dry-run apply
```

**This must print nothing but a `# already correct ...` comment.**

**Why this one matters so much.** If it prints commands, the tool believes the
firewall does not match what it wants — on a gateway it has just finished
configuring. That means `iptables-save` on your device renders one of our rules in a
form we did not anticipate, and the watchdog will rebuild the firewall every 30
seconds forever, zeroing the guard's counters each time and reporting NOT HEALTHY on a
working gateway. That exact defect is why the marker exists. **If you see commands
here, stop, save the output and `iptables-save -t mangle -t filter`, and send them to
me.** It is not dangerous, but it is the failure I most want to catch.

Next, confirm the jump is in **position 1**, not merely present:

```sh
iptables -t filter -S FORWARD | head -5
iptables -t mangle -S PREROUTING | head -5
```

Our `-A FORWARD -i wgsrv1 -m comment --comment "vpnpbr" -j VPNPBR_FWD_A` should be the
**first** rule. If a UniFi chain sits above it, the guard may never be entered — and
the tool is now supposed to notice that and repair it, which Phase 8 tests directly.

Finally, ask the kernel rather than trusting our bookkeeping:

```sh
/data/vpn-pbr/vpn-pbr.sh status | sed -n '/does the mark actually steer/,$p'
```

This runs `ip route get` with the discovered mark and reports which device the kernel
picks. It should name your tunnel. Everything else in `status` proves what we
*installed*; only this proves the installation *has the effect we wanted*.

It prints **two** answers, and the distinction is the point:

* **locally-generated (output path)** — where a packet the *gateway itself* creates
  would go with that mark.
* **forwarded from wgsrv1 (input path)** — where a packet that *arrived on your
  WireGuard server interface* would go. This is your traffic, and it is a genuinely
  different lookup: only the input-path walk can match `iif` selectors, and your
  device's rule table already contains six `iif <iface> goto <prio>` rules. If UniFi
  ever emitted one for `wgsrv1`, forwarded traffic would skip the fwmark rule
  entirely while the output-path answer still looked perfect.

**The forwarded line is the one that has to name your tunnel.** If it says "could not
be tested", the tool could not find an address on `wgsrv1` to build the probe with;
tell me, and treat the OK as partial.

### Start the watchdog now

```sh
/data/vpn-pbr/vpn-pbr.sh install
systemctl is-active vpn-pbr.service      # must print: active
```

**Why here and not later.** Everything from Phase 4 onwards assumes something is
watching and repairing — Phase 5 in particular says browsing "should resume on its
own" after you re-enable the tunnel. `install` used to live in Phase 6, so those
phases were run against a gateway with no watchdog at all, and the promise could not
be kept: nothing would re-apply, and if UniFi handed the re-enabled client a
*different* routing table (the exact case Phase 6 exists to test) the installed rules
would keep marking with the dead mark and browsing would stay dead indefinitely. The
tool itself says so — with no service running, `status` prints "the watchdog is NOT
running, so nothing will repair this on its own", contradicting the runbook at the
worst possible moment. Installing here also means Phase 5 exercises the watchdog's
degraded loop, which is otherwise never tested on the device at all.

---

## Phase 4 — Prove it actually anonymises

Now connect the travelling laptop to the WireGuard server as you normally would, and
from the laptop:

```sh
curl -4 https://ifconfig.me ; echo
```

**Expected:** a NordVPN exit address. **Failure:** your home broadband address — which
means traffic is being forwarded out the WAN instead of the tunnel. That is the exact
leak this project exists to prevent; stop and collect `vpn-pbr status` plus
`iptables-save -t mangle` before changing anything.

Then check the things that leak *around* a working tunnel:

```sh
curl -6 https://ifconfig.me ; echo        # should FAIL or time out (IPv6 is guarded)
```

Use a browser-based DNS-leak test as well. Note the known gap, documented honestly:
DNS queries your laptop sends *to the gateway itself* are resolved by the gateway over
its home WAN. If that matters to you, point the laptop at a resolver reached through
the tunnel instead.

Confirm the counters are moving — this is the evidence that traffic is genuinely
being steered rather than merely permitted:

```sh
/data/vpn-pbr/vpn-pbr.sh status | sed -n '/counters/,/steer/p'
```

The `MARK` rule's packet counter should be climbing.

---

## Phase 5 — Prove the kill switch, which is the whole point

A leak guard nobody has ever seen fire is a guess. Make it fire.

With the laptop connected and browsing, **disable the NordVPN client in the UniFi UI**
(or stop that tunnel). Then, from the laptop:

```sh
curl -4 --max-time 10 https://ifconfig.me ; echo
```

**Expected: this fails or times out.** That is success — the guard is dropping traffic
that would otherwise have escaped via your home WAN.

**Failure: it returns your home IP address.** The guard is not working; disconnect the
laptop and tell me before using this while travelling.

Confirm the guard, not something else, did it:

```sh
dmesg | grep vpn-pbr-leak-drop | tail
/data/vpn-pbr/vpn-pbr.sh status        # DROP counter should be rising
```

Meanwhile, check you have **not** been locked out: from the laptop you should still
reach the gateway's web UI and your LAN devices, because both are exempt from the
guard. If you cannot, that is the lockout scenario — go to the Recovery ladder.

Re-enable the tunnel in the UI. Within one watchdog interval (30 s by default),
`status` should return to HEALTHY and browsing should resume on its own — this is the
watchdog you installed at the end of Phase 3 doing its job, and it is worth watching
happen rather than intervening. If nothing recovers within two intervals, check
`systemctl is-active vpn-pbr.service` first: `status` will tell you plainly when there
is no watchdog to do the repairing.

---

## Phase 6 — Prove it survives a reboot

Cheap version first. `simulate-reboot` reproduces post-boot conditions *and then runs
the real recovery*, in three steps: it removes the systemd unit and stops the watchdog
(a reboot rebuilds `/etc`, so the unit is genuinely gone), removes every firewall rule
(UniFi rebuilds its firewall from scratch), and **leaves `/data` untouched on purpose**
— so the state file still claims a mark is applied while the rules are gone, which is
exactly the mismatch a real boot presents. It then executes the real
`/data/on_boot.d/25-vpn-pbr.sh`, standing in for `udm-boot`, which reinstalls the unit
and restarts the watchdog.

```sh
/data/vpn-pbr/vpn-pbr.sh --dry-run simulate-reboot     # read it
/data/vpn-pbr/vpn-pbr.sh simulate-reboot
sleep 40
/data/vpn-pbr/vpn-pbr.sh status                        # HEALTHY again?
```

So it **ends with the unit installed and the watchdog running**, not removed. An
earlier version of this document said the opposite and told you to run `install`
afterwards to "put the watchdog back". That was harmless in effect — `install` is
idempotent — but it taught the wrong model of what the command does, and a reader who
believed it would conclude the boot hook had failed whenever `status` came back healthy
without their intervention. Confirm rather than assume:

```sh
systemctl is-active vpn-pbr.service          # should already print: active
```

Note what this does **not** prove: it stands in for `udm-boot` by calling the hook
directly. If `udm-boot` is not installed (see Phase 1a), `simulate-reboot` still passes
and a real reboot still loses everything. Only the real thing tests link 2 of the chain.

```sh
reboot
```

After the gateway comes back (give it a few minutes — UniFi rebuilds its own firewall
at boot and the watchdog waits for it):

```sh
systemctl is-active vpn-pbr.service
/data/vpn-pbr/vpn-pbr.sh status
```

**What a real reboot tests that `simulate-reboot` cannot:** UniFi recreates its
routing tables from scratch, and nothing guarantees it picks the same table number,
and therefore the same fwmark. That is precisely why the mark is discovered on every
apply instead of remembered — and a real reboot is the only way to see it happen.
Compare `status`'s reported mark with what you recorded in Phase 0.

---

## Phase 7 — Prove the escape hatch

The thing you will reach for at an airport when the internet has stopped working:

```sh
/data/vpn-pbr/vpn-pbr.sh clear
```

**Expected:** it reports every rule removed, and the laptop gets internet again —
*unprotected*, straight out your home WAN. Crucially, wait **two full watchdog
intervals** and check the rules stay gone:

```sh
sleep 70
/data/vpn-pbr/vpn-pbr.sh status              # should still show nothing installed
```

**Why the wait matters, and what this sleep can and cannot prove.** `clear` sets a
flag that tells the watchdog to stay out of the way, and getting that right took two
attempts.

The first version wrote the flag *after* the rules came down, so a watchdog pass
landing in between reinstated everything and then found itself permanently disabled.
Moving the write to before the removal was recorded as the fix. **It was not.** It
closed a window of a few hundred milliseconds and left a much larger one wide open:
the watchdog reads the flag once at the top of each pass and then spends one to two
seconds in its read-only health check, dumping four full firewall tables. Any `clear`
starting inside *that* window was still guaranteed to lose, because the apply that
followed never looked at the flag again — it put every rule back, DROP included, and
reset the flag to 0, fully re-arming the tool. You were told the escape hatch worked
and your internet was still dead.

The real fix is that `apply` now re-reads the flag *after taking the lock*, so a
watchdog-initiated apply that raced a `clear` sees the flag that `clear` wrote and
declines. A human typing `apply` still re-engages, which is the documented way back.

Be clear-eyed about this step: **passing it does not prove the race is fixed**, only
that it did not happen this time. The race is now covered by an automated test that
runs the real watchdog loop and issues `clear` during the health check, with a control
run proving the same harness catches the old code. What this sleep is genuinely good
for is the *other* half — that the flag persists and the service honours it on your
device, with your `/data` and your systemd.

Then re-engage:

```sh
/data/vpn-pbr/vpn-pbr.sh apply
```

---

## Phase 8 — Prove it notices UniFi fighting back

This tests the most dangerous silent failure found in review.

Note the first rule of `FORWARD`, then **Force Provision the gateway from the UniFi
UI** (or change any firewall setting, which makes UniFi rewrite its chains):

```sh
iptables -t filter -S FORWARD | head -3
/data/vpn-pbr/vpn-pbr.sh status
```

**What used to happen:** UniFi inserts its own chain at position 1, our guard jump
slides to position 2 below a rule that accepts the traffic, and the guard is never
entered again — while `status` cheerfully reported HEALTHY and the "has UniFi wiped
us?" counter stayed at zero. Forever.

**What should happen now:** if our jump is displaced, `status` reports **NOT HEALTHY**,
and within one watchdog interval the jump is back at position 1 and the `reapplies`
counter has incremented. Check:

```sh
sleep 40
iptables -t filter -S FORWARD | head -3      # ours should be first again
/data/vpn-pbr/vpn-pbr.sh status              # reapplies should have gone up
```

---

## Recovery ladder

Work down this list; each rung is more disruptive than the last, and **the order
changed in round 5** because the old one put the most destructive rung first and then
listed a rung that the first one silently disabled.

Two things to know before you start, because they explain the ordering:

* **`clear` and `uninstall` both set a persistent `disabled` flag**, and while it is
  set the watchdog skips every pass without even reading your config. So once you have
  used rung 2, 3 or 4, **editing the config does nothing at all** until you run
  `/data/vpn-pbr/vpn-pbr.sh apply`, which is the only command that clears the flag.
  The old ladder said "work down the list", and a reader who did exactly that reached
  the `KILLSWITCH=0` rung after `clear` and waited thirty seconds for a change that
  could never be picked up.
* **Nothing puts `vpn-pbr` on your `PATH`.** Every command below needs the full path.

1. **Set `KILLSWITCH=0` in `/data/vpn-pbr/config`.** The watchdog re-reads the file
   every pass, so this takes effect within one interval with no restart. Least
   disruptive rung, and usually the right one: if the tunnel is *up* and the guard is
   dropping something it should not, this restores your browsing through the VPN with
   only the drop rule gone.

   **If the tunnel is DOWN, this rung now also removes the marking** — deliberately,
   and it is worth knowing why. It used to remove only the drop rule and keep marking
   your traffic into the tunnel's routing table; but when a client is down UniFi
   replaces that table's route with a blackhole, so every packet was still silently
   discarded. You had turned off the kill switch and still had no internet, with
   nothing explaining it. Now the steering comes out too, your traffic leaves by the
   normal WAN, and the tool says so in plain words. **That is a leak** — you are
   browsing from your home address. Set it back to `1` once you are sorted.

2. **`/data/vpn-pbr/vpn-pbr.sh clear`** — removes every rule and tells the watchdog to
   stay away. Your traffic goes out the home WAN, unprotected but working. More
   disruptive than rung 1 because it also removes the steering *and* latches the
   `disabled` flag described above.

3. **`systemctl stop vpn-pbr.service && /data/vpn-pbr/vpn-pbr.sh clear`** — if `clear`
   alone did not stick.

4. **`/data/vpn-pbr/vpn-pbr.sh uninstall`** — stops and removes the watchdog, clears
   the rules, and renames the boot hook so a reboot cannot bring it back. Your config
   is kept.

5. **Reboot the gateway.** Only useful if the hook has been renamed (rung 4) — a plain
   reboot otherwise reinstalls everything from `/data`.

6. **Manual, from a console.** Inventory **all four tables**, not just `filter`:

   ```sh
   for t in filter mangle nat; do iptables -t $t -S | grep vpnpbr; done
   ip6tables -S | grep vpnpbr
   ```

   `iptables -S` with no `-t` reads the *filter* table only, which is where 9 of the
   21 installed rules live. The old ladder printed exactly that command, so an
   operator following it literally would delete the guard, conclude vpn-pbr was gone,
   and still have every packet marked into a possibly-blackholed routing table with a
   `MASQUERADE` rule in `nat POSTROUTING` — and no rung 7 to reach for.

   Remove in this order: first the **jumps out of the built-in chains** (`-A FORWARD`,
   `-A PREROUTING`, `-A OUTPUT`, `-A POSTROUTING` … `--comment vpnpbr -j VPNPBR_*`),
   then `-F` and `-X` each `VPNPBR_*_A` / `VPNPBR_*_B` chain. Delete the `MASQUERADE`
   rule explicitly — it is a bare `POSTROUTING` rule with no chain of ours to flush,
   so flushing chains will not touch it.

### Getting back to normal — per rung, because they do not all undo the same way

The old version of this line said "`apply` (and `install` too, if you used rung 4 or
5)", which was wrong in two different directions and wrong in the worst possible
place: the instructions you follow when you are already in trouble. Rung 4 renames a
file, and no amount of `apply` renames it back — so an operator who followed the
ladder ended up with a gateway that reported HEALTHY, worked perfectly, and lost
everything at the next reboot, with nothing anywhere warning them. Rung 3 stops the
service, and `apply` does not start it, so you would be applied-but-unwatched: correct
right now, and unrepaired the next time UniFi wipes the rules.

Undo the rung you actually used:

**The rung numbers below are the rung numbers above.** An earlier version of this
table had drifted out of step with the ladder — it carried a phantom "renamed the hook"
row, so from rung 3 onward every row described the undo for a *different* rung than the
one it was numbered. Somebody following it after `uninstall` would have been given
rung 3's instructions.

| Rung | What it did | Exactly how to undo it |
|---|---|---|
| 1 | `KILLSWITCH=0` in the config | Set `KILLSWITCH=1` again, then `vpn-pbr apply` |
| 2 | `vpn-pbr clear` | `vpn-pbr apply` — this also clears the `disabled` flag |
| 3 | `systemctl stop` **and** `clear` | `vpn-pbr apply` (clears the flag and reinstalls the rules), **then** `vpn-pbr install` (rewrites the unit and restarts the watchdog) |
| 4 | `vpn-pbr uninstall` | **Rename the hook back** — `mv /data/on_boot.d/25-vpn-pbr.sh.disabled /data/on_boot.d/25-vpn-pbr.sh` — then `vpn-pbr use <iface>`, then `vpn-pbr install` |
| 5 | rebooted after rung 4 | Exactly as rung 4; the reboot changed nothing that needs separate undoing |
| 6 | hand-deleted rules | `vpn-pbr apply` |

Two traps in that table are worth stating outright, because both were wrong here once
and both fail *silently*:

**Rungs 2, 3 and 4 all latch the `disabled` flag**, and `install` does not clear it —
only `apply` (or `use`) does. An undo of "just run `install`" therefore gives you a
running watchdog that deliberately does nothing on every pass: no rules, no leak guard,
and a `status` that says so only if you read past the first line. Every rung that ran
`clear` or `uninstall` needs an `apply` in its undo, and that is why rung 3's row has
two commands rather than one.

**Rung 4 renames a file, and no amount of `apply` renames it back.** `uninstall` moves
`/data/on_boot.d/25-vpn-pbr.sh` to `…​.sh.disabled` precisely so a reboot cannot
resurrect the tool. Restore the rules without restoring that name and you get a gateway
that reports HEALTHY, works perfectly, and loses everything at the next reboot — the
exact silent outcome this section exists to prevent, reached by following the section.

Then confirm with `vpn-pbr status` and check by eye that it says HEALTHY and that the
service line says `active (unit installed)`. **And if you used rung 4 or 5, check the
hook is back by name** — not that the directory merely exists:

```sh
ls -l /data/on_boot.d/
# want: 25-vpn-pbr.sh          NOT: 25-vpn-pbr.sh.disabled
```

**Before you touch anything on the gateway, check what you would lose.** Run `tmux ls`
and `ps -eo pid,etime,cmd --sort=-etimes | head` — a reboot ends every session and any
long-running job on the box.

---

## What is still not proven, even after all of this

Honest list, so nobody mistakes a green run for a guarantee:

- **Long-run watchdog behaviour.** Weeks of uptime, flash wear from state writes,
  journal growth, and behaviour across many UniFi reprovisions are not covered by
  anything here. `status`'s `applies`/`reapplies` counters are the signal to watch;
  if `reapplies` climbs steadily, UniFi is fighting us and I want to know. (The loop
  itself is no longer entirely untested: the suite runs the real `watch` loop and
  issues `clear` while a pass is inside its health check. But that is one scenario
  over twenty seconds, not weeks of real operation.)
- **Concurrency in the wild.** The lock is tested with stubs only. Two writers
  colliding on a real gateway (watchdog + your `use` command at the same instant) has
  never been observed.
- **Firmware upgrades.** A UniFi OS upgrade rebuilds more than a reboot does, and the
  `udm-boot` package that runs our hook lives *outside* `/data` — so a firmware
  upgrade can remove the one piece that starts everything. Re-check after any upgrade.
- **`MARK` being overwritten by a later UniFi rule.** *Resolved for the current
  configuration* — see Phase 0's `01-mangle-before.txt` notes: `UBIOS_PREROUTING_PBR`
  runs after us but every one of its `-j MARK` rules is gated on an ipset containing
  only the seven LAN VLANs, and not the WireGuard server's `192.168.5.0/24`. It
  remains *unresolvable in general*, because nothing in the tool can detect it — from
  our side everything looks installed. Re-check the ipsets after a firmware upgrade,
  and after adding the WireGuard subnet to any Traffic Route in the UI. The Phase 3
  `ip route get` check and the Phase 4 real `curl` are the only things that would catch
  it happening.
- **Reboot persistence, because `udm-boot` is not installed on this gateway.** See
  Phase 1a. Until it is, the boot hook is present and inert, and `simulate-reboot`
  cannot tell you so — it invokes the hook directly, standing in for the very
  component that is missing.
- **Interface renumbering.** UniFi renumbers `wgclt*` when clients are removed and
  re-added, and this has already bitten you once. Trust the endpoint hostname in
  `vpn-pbr list`, not the number.

## Tell me what you find

Two of the original four are now answered, so they are recorded here rather than asked
again — and the reasoning is written out above, because the next person needs to know
how the questions were settled, not merely what the answers were.

**Answered (2026-08-15, from the real gateway):**

- *Does UniFi mark in `PREROUTING`?* Yes, in `UBIOS_PREROUTING_PBR`, after us — but
  every rule is gated on an ipset holding only the seven LAN VLANs, and not the
  WireGuard server's `192.168.5.0/24`. Our mark survives. Re-check after a firmware
  upgrade or after adding the WireGuard subnet to a Traffic Route.
- *Does UniFi withdraw a tunnel's `ip rule` when the client is disabled?* Yes —
  observed directly. Both of `wgclt4`'s rules disappeared and every later rule
  renumbered up by two; re-enabling restored them exactly. That is what makes UniFi's
  bit-16 blackhole reachable, and therefore what makes `UNIFI_FAILCLOSED_BIT` worth
  having.

**All answered, on 2026-08-16:**

1. **Phase 1a — `udm-boot`.** Installed and `enabled`. The unit globs
   `/data/on_boot.d` at `network-online.target`, as documented.
2. **Phase 3's second `--dry-run apply`.** Printed only `# already correct`. Convergence
   holds against a live UniFi ruleset — the property the whole design rests on, and one
   that could never be tested off-device.
3. **Phase 5 — the kill switch.** 392 packets DROPped with the tunnel disabled and a
   client connected, 26 rate-limited log entries, nothing to the WAN. Bar 2b.
4. **Phase 3's steering probe.** The forwarded line named the tunnel:
   `1.1.1.1 from 192.168.5.2 dev wgclt4 table 178.wgclt4 mark 0x6a0000`. It had never run
   on real hardware and was expected to report "could not be tested".
5. **Phase 1's `list`.** All five clients shown with exactly the predicted marks, once a
   stale `CANDIDATE_RE` was removed from the config — see the note in Phase 1.
6. **Phase 6 — the reboot.** Rules restored automatically. The unit file's timestamp
   proves `/etc` was rebuilt and the boot hook recreated it, so `udm-boot` is
   load-bearing rather than belt-and-braces. 129 packets were dropped in the ~40s
   window before UniFi published its routing policy — the boot gap, guarded.
7. **Phase 7 — the escape hatch.** `clear` survived two full watchdog passes and
   `apply` restored everything.

8. **Phase 8 — displacement detection and repair.** A foreign rule was inserted at
   `FORWARD` position 1 (deliberately inert: both addresses from TEST-NET-1, so it can
   never match real traffic — a more deterministic trigger than hoping a UI change makes
   UniFi rebuild the chain). Our jump slid to position 2. `status` reported **NOT
   HEALTHY** even though the jump was still present, and the watchdog restored it to
   position 1 within one interval: `reapplies` 5 → 6.

   That is the worst defect this project ever had — UniFi prepends its own chain, our
   guard slides below something that ACCEPTs, and every diagnostic reads healthy while
   traffic leaks — shown being caught and repaired on real hardware. It is also why
   `guard_installed()` walks `FORWARD` in order rather than grepping for the jump: a
   presence check passes in exactly this situation.

**Phases 0–8 are complete.** Every one has been run on the gateway. **Phase 9, below, is
partly outstanding** — its first step has been run and found a defect; its second and
third have not.

---

## The R12 build, deployed 2026-08-17

Round 12 changed only what `status` *says*, never what the firewall does — ten fixes,
every one of them in the reporting layer or in a guard that is a no-op in a healthy
configuration. That claim was checked twice, and the second check is the one that counts.

**Off-device:** the emitted command sequence was diffed between the pre-R12 release and
the R12 build under identical fixtures. Both emit 42 commands, byte-identical.

**On-device, which is the check that settles it:** after deploying,
`--dry-run apply` printed `# already correct for wgclt4 (mark 0x6a0000/0x7e0000) — no
commands needed`. The new code's plan agrees exactly with the rules the *old* code had
installed, so the redeploy touched nothing. `status` reported HEALTHY, the journal held
only the two startup lines, and `applies / reapplies` stayed at 5 / 6 — no rebuild loop.

`systemctl show vpn-pbr -p ActiveEnterTimestamp` matched the journal's "watchdog service
installed and started" to the second, which is how you know the *new* code is the code
that is running. That check is not ceremony: `tar -x` gives the script a new inode, so a
running watchdog will happily keep executing the old copy for months while `deploy.sh`
prints success and `status` says HEALTHY.

### The gateway settled a fixture question at the same time

R12 corrected the `ip route get` stub, which had been emitting `src` and `uid` on both
paths and omitting `mark` altogether. The forwarded shape was rebuilt from the transcript
recorded above; the OUTPUT-path shape was *inferred*. The device confirms both, field for
field:

```
output path:    1.1.1.1 dev wgclt4 table 178.wgclt4 src 10.5.0.10 mark 0x6a0000 uid 0
forwarded path: 1.1.1.1 from 192.168.5.2 dev wgclt4 table 178.wgclt4 mark 0x6a0000
```

Note what differs: the forwarded answer carries **no `src` and no `uid`**, and both echo
the mark back. The inferred half is now a capture, which matters because the whole reason
that stub was wrong is that somebody once wrote down what they expected instead of what
the device printed.

### Phase 9 — provoking the degraded states

**Status: step 1 RUN — it found a HIGH defect, and the fix is now VERIFIED ON THE
DEVICE (2026-08-25). Steps 2, 3a and 3b have all now RUN. Step 3b needed correcting
first — the obvious version of it tests nothing — and the corrected version found a
fifth defect. Every phase of this document has now been run on the gateway.**

Steps 2 and 3 exercise the REFUSED and MISMATCH verdicts, which R12 rewrote and which no
fixture can prove right about a real gateway — the same category as the defect step 1
found. They are written out at the end of this phase.

#### Step 1 — an empty WGSRV, and what it found

R12 changed ten things about what `status` says in states the gateway is not normally in.
Convergence proves none of it broke the firewall; it proves nothing about whether the new
sentences are *true*. So the states were provoked deliberately. The first one took about
ten seconds and found a HIGH defect in R12's own fix.

**The test.** Blank `WGSRV`, run `apply` (which must refuse and leave the live rules
alone), then read `status`:

```bash
cd /data/vpn-pbr && cp config config.bak
sed -i 's/^WGSRV=.*/WGSRV=""/' config
./vpn-pbr.sh apply          # refuses, removes nothing
./vpn-pbr.sh status
cp config.bak config && ./vpn-pbr.sh apply
```

**What it printed, and why every line of it was wrong.** R12 had stopped
`guard_installed()` from *certifying* a guard over an empty coverage set — correct, and
the fix that round was written for. `status` then swung to the opposite error:

```
WARNING: the leak guard is NOT installed, so traffic from your VPN
clients is NOT protected right now — it leaves by the normal WAN, in
the clear, from your home address.
Your config asks for KILLSWITCH=1, so this should NOT be
happening: the guard was refused or removed. Run: vpn-pbr apply
```

Ten lines further down, the same command's own counters section printed
`Chain VPNPBR_FWD_B (1 references)` with **2.65 million packets** through its RETURN to
`wgclt4` and 0 through its DROP. The guard was installed, hooked, and working.

Three distinct faults, in ascending order of harm:

1. **The claim was false** — and false in the loudest words the tool owns, self-contradicted
   on the same screen.
2. **The cause was invented.** "The guard was refused or removed": the refusal
   deliberately removed nothing, and says so in its own output one line earlier.
3. **The remedy could not work.** `vpn-pbr apply` refuses outright while `WGSRV` is empty,
   so the instruction is a loop. This is precisely the defect round 7 removed from the
   no-watchdog branch — *never promise a repair that cannot happen* — reintroduced in a
   different branch five rounds later.

**The lesson, which is the one this project keeps paying for.** "I cannot certify" is not
"there is no guard". R12 fixed a false *reassurance* and created a false *alarm*, because
both come from the same root: answering a question the available evidence does not settle.
A false alarm is the safer of the two — it makes you look, and looking reveals the truth,
whereas false reassurance makes you stop looking — but "safer error" is not "correct".

**The fix reads the firewall instead of guessing.** A new `guarded_ifaces()` asks the live
`FORWARD` chain what it is guarding, with no reference to the config at all — the opposite
direction from `guard_installed()`. When intent is missing, fact is the only thing left
worth printing:

```
WGSRV is empty, so this command cannot say what SHOULD be guarded.
What IS guarded, read from the live FORWARD chain: wgsrv1
Those rules are still in force — the refusal above removed nothing,
so traffic on those interfaces is still failing CLOSED.
Fix: set WGSRV in /data/vpn-pbr/config (e.g. WGSRV="wgsrv1"), THEN run: vpn-pbr apply
```

Two smaller faults surfaced in the same output and are fixed with it. The configuration
block *silently omitted* its `inbound server` line, because a `for` loop over an empty
`WGSRV` prints nothing — the reader had to notice an absence to learn the most important
fact on the screen. And the steering probe said `forwarded from <none>`, which reads as a
broken probe rather than "there is no inbound interface, so there is nothing to ask
about".

**A consequence worth recording for whoever edits this next.** Because `cmd_status` now
intercepts the empty-`WGSRV` case *before* reaching `guard_installed()`, that function's
own empty-set refusal is no longer reachable from `status`. It is kept deliberately, as
the correct answer to "is an empty set covered?" for any future caller — but the
*behaviour* an operator sees is now guaranteed by the branch above it. Do not delete
either one on the grounds that the other exists.

**Confirmed on the gateway, 2026-08-25.** The fix was deployed and the same test re-run.
All three corrections hold, and note that what matters most is what is now *absent*:

```
inbound server    : <none configured — nothing will be protected>
...
WGSRV is empty, so this command cannot say what SHOULD be guarded.
What IS guarded, read from the live FORWARD chain: wgsrv1
Those rules are still in force — the refusal above removed nothing,
so traffic on those interfaces is still failing CLOSED.
Fix: set WGSRV in /data/vpn-pbr/config (e.g. WGSRV="wgsrv1"), THEN run: vpn-pbr apply
...
forwarded (input path): not tested — no inbound interface is
configured, so there is no traffic of this kind to ask about.
```

No claim that traffic is leaving in the clear, no invented cause, and a remedy that can
actually succeed. `guarded_ifaces()` — new code whose awk had only ever parsed fixtures —
read `wgsrv1` correctly out of a real `iptables-save` dump on its first run against
hardware. Restoring the config printed `already correct`, so nothing was rebuilt.

#### Steps 2 and 3 — the procedure, and what running it found

These reach the two verdicts R12 rewrote that step 1 did not touch. Both need a state
where UniFi's fwmark rule for the tunnel is *withdrawn*, which is what UniFi does when a
VPN client is disabled in the UI.

**Why these matter more if your outbound tunnel is OpenVPN.** The failure-mode table in
the README makes a distinction that decides how load-bearing the kill switch is.
WireGuard is connectionless: when the far end stops answering, the interface stays up and
its default route stays in the table, so traffic black-holes and *does not leak*. The most
likely everyday failure is the safe one, and the guard is belt-and-braces.

An OpenVPN client is not like that. When it disconnects the **interface goes down**, its
route vanishes, and the marked packet falls through UniFi's rule list to the WAN
catch-all — a real leak, in the clear, from your home address. The only thing in front of
it is our `FORWARD` DROP.

So on a gateway whose outbound client is OpenVPN (`tunovpnc*`), the kill switch is
load-bearing rather than defensive, and these two steps test your *most likely* outage
rather than a contrived one. Two consequences worth acting on:

* `UNIFI_FAILCLOSED_BIT=1` is worth more here than with WireGuard. It puts UniFi's own
  routing-layer blackhole underneath our DROP, so a leak has to defeat two independent
  layers instead of one.
* Our `MASQUERADE` rule becomes load-bearing too. UniFi's blanket
  `-A UBIOS_POSTROUTING_USER_HOOK -o wgclt+ -j MASQUERADE` matches WireGuard clients
  only — that wildcard never matches `tunovpnc1`, so nothing else is doing the source
  translation for you.

#### Step 3a — RUN AND PASSED, 2026-08-25: fail-closed against an OpenVPN interface-down

With the rules installed, `tunovpnc1` was disabled in the UniFi UI. `status` reported NOT
HEALTHY, `no routing policy for tunovpnc1`, and *"The leak guard IS installed, so traffic
is failing CLOSED"* — and the counters proved it rather than asserting it:

```
Chain VPNPBR_FWD_A
  7       14  1102 LOG    ... prefix "vpn-pbr-leak-drop:"
  8       51 15536 DROP
```

**Why this is not a repeat of Phase 5.** Phase 5 disabled a *WireGuard* client. WireGuard
is connectionless, so the interface stayed up, its default route stayed in the table, and
traffic would have black-holed even with no guard at all — the DROP was belt-and-braces.
Here an *OpenVPN* interface went **down**: the route genuinely vanished and the marked
packets genuinely would have fallen through UniFi's rule list to the WAN catch-all. This
is the leak path, and it is the ordinary failure mode of an OpenVPN outbound client. 51
packets dropped instead of leaked. `reapplies` 10 -> 11 as the watchdog noticed.

#### Step 3b — RUN, BUT IT TESTED NOTHING. Read this before repeating it.

The intent was to reach the REFUSED and MISMATCH verdicts — the two branches round 12
rewrote after finding they announced "traffic is being DROPPED ... not being routed
anywhere" over a live WAN leak. With the rules cleared and the tunnel down, `status`
printed:

```
(no mark resolved, so there is nothing to test)
```

**The whole steering probe is inside `if [ -n "$MARK" ]`.** When UniFi withdrew the
tunnel's `ip rule`, mark *discovery* failed, `$MARK` was empty, and the block
short-circuited before reaching either target branch. The test could not have worked.

This is worth recording as a method error, not just a mis-step. The review lens that found
those defects reached them by pinning `MARK_OVERRIDE` in its lab, and that was read as
incidental scaffolding when it was load-bearing: on real hardware a withdrawn tunnel takes
the mark with it, so the *only* way to reach a "mark resolved but route wrong" state
deliberately is to supply the mark yourself.

**The corrected procedure.** `MARK_OVERRIDE` supplies the mark directly and skips
discovery, so the probe still runs with the tunnel down:

```bash
cd /data/vpn-pbr && cp config config.bak2
sed -i 's|^MARK_OVERRIDE=.*|MARK_OVERRIDE="<the mark status printed while healthy>"|' config
# disable the outbound client in the UI
./vpn-pbr.sh apply && ./vpn-pbr.sh status   # rules installed -> MISMATCH, "this is a leak"
./vpn-pbr.sh clear && ./vpn-pbr.sh status   # nothing marking -> "nothing is marking either"
# re-enable the client
cp config.bak2 config && ./vpn-pbr.sh apply
```

Which branch it lands in depends on what UniFi leaves behind: MISMATCH if the mark falls
through to the WAN catch-all, REFUSED if the tunnel's table survives holding only a
blackhole route. Either one exercises code that fixtures alone have ever tested.

**RUN 2026-08-25, and it found a fifth defect.** Both arms landed on MISMATCH.

*Arm 2 (rules cleared)* was correct in every clause, which closes the round-12 fix on
hardware:

```
MISMATCH — UniFi would not route a marked forwarded packet out tunovpnc1, and
nothing is marking either. Your traffic is UNMARKED and is following
the ordinary WAN route, in the clear. Run `apply`.
```

*Arm 1 (rules installed)* was false:

```
MISMATCH — ... Marking is installed but UniFi is sending it somewhere else; this is a leak.
```

Eight lines above it, in the same output, its own counters read `LOG 60` and
`DROP 508` — up from 51 at the start of the window. **Those were the packets it called a
leak.** Traffic was failing closed, exactly as designed.

That arm was original text: round 12 added the "nothing is marking" and "unreadable"
arms and left this one asserting an outcome without consulting the guard. It is the
mirror image of the round-13 defect, five hours later — there `status` denied a guard
that existed, here it denied the protection a guard was actively providing.

**The direction is what makes it dangerous.** The obvious reaction to being told you are
leaking is to reach for `KILLSWITCH=0`, which removes the DROP and creates the real leak
the message wrongly reported. A false warning that provokes a harmful remedy is worse
than no warning at all.

Fixed in R14: the verdict reads the firewall and says *failing CLOSED, not leaking* when
the guard is installed, and names a genuine leak only when `KILLSWITCH=0` or the guard is
actually absent. An existing R9 assertion had been demanding the word "leak" in exactly
this state for four rounds — a test encoding the defect, which is worth more attention
than the code fix.

**Step 2 — the "nothing is marking" path.** Low risk, brief.

```bash
wg show wgsrv1 latest-handshakes    # confirm nobody is connected FIRST
./vpn-pbr.sh clear && ./vpn-pbr.sh status && ./vpn-pbr.sh apply
```

**Step 3 — the REFUSED / MISMATCH verdicts.** Disable the outbound client in the UniFi UI
while the rules are cleared, then read `status`. Expect it to say the traffic is
**unmarked and leaving by the WAN — a leak, not a drop**. Before R12 this state announced
"traffic is being DROPPED ... not being routed anywhere", i.e. failing closed, over a live
leak.

**What this costs while it is in effect, so the decision is made with the price known:**
anything routed through the tunnel loses its route, and with our rules cleared any
connected WireGuard client exits via the WAN unprotected. Harmless if you are at home with
nobody dialled in — which is what the `latest-handshakes` check is for. Re-enable the
client and run `apply` afterwards.

### Mixed A/B slots are expected, not a fault

`status` on this gateway shows `VPNPBR_PRE_A` alongside `VPNPBR_FWD_B`. That looks wrong
and is not. `live_slot()` takes the chain base as an argument, so every chain family
tracks its own live slot; the two diverge as soon as one family is rebuilt without the
other, which is exactly what the Phase 8 displacement repair does — that defect lives
entirely in `FORWARD`. Both chains are hooked and both are converged. Do not "fix" this
by forcing the suffixes to agree: which slot is live is discovered per family, precisely
so a rebuild of one cannot flush a chain the other is still jumping into.

---

## The R15 build, deployed 2026-08-26

Round 15 rewrote how `status` decides "leak or drop": one predicate,
`traffic_fails_closed()`, now answers that question everywhere, replacing three rounds of
teaching individual branches to read the firewall. Like R12 and R13, every change lives
in the reporting layer — so the redeploy should touch nothing. That is a prediction, and
predictions are worth more than reassurances because they can fail in public.

**Off-device, before touching the gateway:** the R14→R15 diff was searched for any change
to a line that emits a command. Two hits, both `echo` strings inside `status` output; no
command-emitting code changed. Prediction: a zero-mutation redeploy.

**On-device, which is the check that settles it:**

    # already correct for tunovpnc1 (mark 0x6a0000/0x7e0000) — no commands needed

The new code's plan agrees exactly with the rules the old code had installed. The
prediction held: the redeploy rewrote nothing, and no VPN user's traffic was interrupted
by it. `status` reported HEALTHY with `degraded=0`.

**Proving the NEW code is the code that is running.** This is not ceremony, and it is the
step most worth understanding if you are new here. `tar -x` writes a new file, which gets
a new inode; the running watchdog holds the OLD inode open and will happily keep executing
the old copy for months while `deploy.sh` prints success and `status` says HEALTHY. Every
other check on this page would pass while the fix you just shipped is not running. The
service restart is what closes that gap, and the timestamps are how you confirm it:

    ActiveEnterTimestamp=Wed 2026-08-26 17:10:27 PDT

    17:10:27  Stopping vpn-pbr...
    17:10:27  vpn-pbr.service: Succeeded.
    17:10:27  vpn-pbr.service: Consumed 9min 11.800s CPU time.
    17:10:27  Started vpn-pbr...
    17:10:27  watchdog starting (interval 30s, servers wgsrv1, target tunovpnc1)

The `ActiveEnterTimestamp` matches the journal's "watchdog starting" line to the second,
and the CPU-time line is the old instance's epitaph — 9 minutes of CPU over its lifetime,
now ended. The journal holds the startup lines and nothing else: no repeating warnings,
so no rebuild loop.

### What the counters say, and one thing they do NOT say

    VPNPBR_PRE_A  rule 6 (MARK)      1660K pkts / 573M
    VPNPBR_FWD_A  rule 2 (RETURN)    1626K pkts / 571M  -> out tunovpnc1
    VPNPBR_FWD_A  rule 8 (DROP)          0 pkts
    POSTROUTING   MASQUERADE         27657 pkts / 5093K -> out tunovpnc1

Read together: 1.66M packets are being marked, and essentially all of them leave via
`tunovpnc1` on rule 2 rather than reaching the DROP. **A DROP counter of zero is the
healthy reading here** — it means no packet has needed the leak guard, not that the guard
is missing. Rule 8's job is to catch what rule 2 fails to route; when the tunnel is up
there is nothing for it to catch. (Phase 9 step 3a is where that counter was watched
climbing 51 → 508 with the tunnel deliberately down, which is the proof it works.)

`applies / reapplies` read 13 / 11. The second number is how many times UniFi or a
reconnect wiped our rules and the watchdog put them back — it is a measure of how hard
the gateway fights us, not an error count.

Counters do NOT prove the redeploy preserved anything: a rule set that UniFi wiped and the
watchdog rebuilt starts its counters at zero again, and `reapplies=11` says that has
happened eleven times. Use the dry-run's "no commands needed" for that claim; the counters
are evidence about traffic, not about continuity.

### The steering probe now shows the new topology

    forwarded from wgsrv1 (input path): 1.1.1.1 from 192.168.5.2 via 10.100.0.1
                                        dev tunovpnc1 table 178.tunovpnc1 mark 0x6a0000

The source address is on VLAN 5, the segment inbound VPN users were moved to. The kernel
is answering about the real post-migration path, not a stale one — which is the useful
property of asking the kernel rather than reading the config back.

### What this deployment did NOT verify

Every R15 change is about what `status` says in states a healthy gateway is not in:
a displaced guard, a flushed chain, a toothless chain, an unreadable IPv6 table. A HEALTHY
gateway cannot exercise any of them, so nothing above is evidence that those verdicts are
right. That evidence comes from the suite (the R15 groups, plus mutation testing that
confirms each fix has a test that fails without it) and from Phase 9, where the degraded
states were provoked deliberately. This deployment establishes only that the working path
still works — which is exactly what a reporting-layer change should establish, and no more.
