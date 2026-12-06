"""mGRE with a multicast underlay remote, among four routers.

Topology (shared with other tests in this directory):

         h0 -- r0 -- lan0 --\\
         h1 -- r1 -- lan1 ---\\
                              u0   (underlay multicast)
         h2 -- r2 -- lan2 ---/
         h3 -- r3 -- lan3 --/

What "multicast-underlay mGRE" means here
-------------------------------------------
The other mGRE modes in this directory (mutest_mgre_static.py and
mutest_mgre_nhrp.py) resolve each peer's overlay address to an underlay
unicast address and send one GRE copy per peer. Here the tunnel's
*remote* address is an IP multicast group instead. Each packet goes out
once, to that group, and the underlay's multicast delivers it to every
router that joined the group.

The kernel joins the group on the underlay interface by itself when a
GRE device whose remote is a group comes up, and decapsulates GRE sent
to the group onto the device, so no ``ujoin`` is needed. nrlsmf needs
no ``map`` either: it reads the remote from the device. ``show tunnel
config`` reports the device as mode "multicast".

Two underlays, one after the other
----------------------------------
1. Flooding: u0 runs its own nrlsmf, ``rmerge`` across its four LANs,
   so every multicast packet reaches every LAN whatever the routers
   joined. This runs on any kernel.
2. PIM: the flooding nrlsmf stops and u0 becomes a PIM-SM router (FRR
   pimd, u0 is the RP, IGMP on each LAN) that forwards the group only
   onto LANs where a router joined it. Every router but r0 sends from
   off the RP's link, so pimd has to learn those senders from the
   kernel's wrong-interface reports. If u0 never routes such a sender
   (an old kernel without IGMPMSG_WRVIFWHOLE and a pimd without the
   WRONGVIF fallback), this phase skips with that reason.

What this test checks
---------------------
* Each router's kernel joins the group on eth0.
* Overlay multicast sent into the tunnel reaches every other router
  before nrlsmf runs.
* show tunnel / show tunnel neighbors / show tunnel config.
* Flooding underlay, classic flooding: one GRE copy per packet from
  r0, to the group, and no unicast GRE copies; u0 delivers it to every
  other router's LAN; every host gets the full rate; every host can
  send to and receive from every other.
* Flooding underlay, elastic (with-frr): every member router
  acknowledges r0, r0 forwards on the tunnel, and the wire still
  carries one copy per packet.
* Flooding underlay: a router whose tunnel goes down leaves the group
  and its host gets nothing while the others keep the full rate; back
  up, it joins again and its host recovers.
* PIM underlay: u0 routes every router that is not on the RP's link
  as a sender (or the phase skips, once that router's GRE reaches u0
  and pimd has the group's (*,G)); u0 sees each router's join and
  forwards the group to every LAN; every other router acknowledges r0
  over it; when a router's tunnel goes down, u0 stops sending the
  group to that LAN, and starts again once it rejoins; every host can
  send to and receive from every other.
"""

from munet.mutest.userapi import script_dir
from munet.mutest.userapi import section
from munet.mutest.userapi import step
from munet.mutest.userapi import test_step
from munet.mutest.userapi import wait_step

import json
import re
import sys
import time

sys.path.insert(0, str(script_dir()))
sys.path.insert(0, str(script_dir().parent))
from all_host_mcast import check_all_host_mcast
from all_host_mcast import host_endpoints
from four_peer_hosts import HOST_LANS
from four_peer_hosts import RECV_HOSTS
from four_peer_hosts import ROUTER_HOST_IFACE
from four_peer_hosts import SOURCE_HOST_ADDR
from four_peer_hosts import cleanup_iperf
from four_peer_hosts import count_gre_pkts
from four_peer_hosts import count_overlay_mcast_pkts
from four_peer_hosts import enable_host_igmp
from four_peer_hosts import setup_host_lan
from four_peer_hosts import start_host_mcast_client
from four_peer_hosts import start_overlay_mcast_servers
from four_peer_hosts import wait_igmp_group
from four_peer_hosts import wait_overlay_mcast_receivers
from smf_cli import check_common_show
from smf_cli import check_group_elastic
from smf_cli import check_show_neighbors
from smf_cli import check_show_tunnel
from smf_cli import check_show_tunnel_config
from smf_cli import cli_cmd
from smf_cli import show_json
from smf_cli import wait_oif_status

# "u0" is u0's interface toward that router's LAN.
ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1", "u0": "eth0"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2", "u0": "eth1"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3", "u0": "eth2"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4", "u0": "eth3"},
}
SENDER = "r0"
U0_RP = "10.0.0.1"
U0_IFACES = ",".join(cfg["u0"] for cfg in ROUTERS.values())

UNDERLAY_MCAST = "239.1.1.1"
OVERLAY_MCAST = "239.0.0.1"
# Dedicated name: kernel fallback gre0 (remote any) steals the overlay
# subnet if addressed; see tunnel-setup comments below.
GRE_DEV = "mgre0"
# Sent into the tunnel with TTL 1 to see that it reaches every peer. No
# host joins it, and no router forwards it on.
PROBE_MCAST = "239.0.0.9"
PROBE_PKTS = 3

WINDOW_S = 4
# h0 sends 8 pps: about 32 packets in WINDOW_S.
MIN_PKTS = 24
MAX_PKTS = 40
# Windows to measure before a short count fails.
SETTLE_TRIES = 3
# nrlsmf's elastic acknowledgement timeout (DEFAULT_ACK_TIMEOUT).
ACK_TIMEOUT_S = 30


def inst(name):
    return f"smf-{name}-mcast"


def wire_counts():
    """GRE from the sender to the group and to unicast, as u0 receives
    it, and the group as u0 sends it onto each other router's LAN."""
    sender = ROUTERS[SENDER]
    # Right after the flow starts the first window can come up short.
    # Measure again while it is short; too many copies fail at once.
    for _ in range(SETTLE_TRIES):
        to_group = count_gre_pkts(
            step, "u0", sender["u0"],
            f"src host {sender['underlay']} and dst host {UNDERLAY_MCAST}", window_s=WINDOW_S,
        )
        if to_group >= MIN_PKTS:
            break
    to_unicast = count_gre_pkts(
        step, "u0", sender["u0"],
        f"src host {sender['underlay']} and not dst net 224.0.0.0/4", window_s=WINDOW_S,
    )
    out = {}
    for name, cfg in ROUTERS.items():
        if name == SENDER:
            continue
        out[name] = count_gre_pkts(
            step, "u0", cfg["u0"],
            f"src host {sender['underlay']} and dst host {UNDERLAY_MCAST}", window_s=WINDOW_S,
        )
    return to_group, to_unicast, out


def check_wire(label, absent=(), unchecked=()):
    """unchecked: LANs whose count does not matter (the flooding underlay
    sends to every LAN whether or not the router there joined)."""
    to_group, to_unicast, out = wire_counts()
    test_step(
        MIN_PKTS <= to_group <= MAX_PKTS and to_unicast == 0,
        f"[{label}] {SENDER} sends one GRE copy per packet to {UNDERLAY_MCAST}: "
        f"{to_group} in {WINDOW_S}s (want {MIN_PKTS}..{MAX_PKTS}), unicast GRE {to_unicast} (want 0)",
    )
    for name, n in out.items():
        if name in unchecked:
            continue
        if name in absent:
            test_step(
                n == 0,
                f"[{label}] u0 does not send {UNDERLAY_MCAST} to {name}'s LAN ({n} in {WINDOW_S}s)",
            )
        else:
            test_step(
                n >= MIN_PKTS,
                f"[{label}] u0 sends {UNDERLAY_MCAST} to {name}'s LAN ({n} in {WINDOW_S}s, "
                f"want at least {MIN_PKTS})",
            )


def check_hosts(label, absent=()):
    for host in RECV_HOSTS:
        n = count_overlay_mcast_pkts(step, host, OVERLAY_MCAST, window_s=WINDOW_S)
        if host in absent:
            test_step(n == 0, f"[{label}] {host} gets no {OVERLAY_MCAST} ({n} in {WINDOW_S}s)")
        else:
            test_step(
                n >= MIN_PKTS,
                f"[{label}] {host} gets the full rate ({n} in {WINDOW_S}s, want at least {MIN_PKTS})",
            )


def wait_u0_joins(routers, present=True, timeout=60):
    for name in routers:
        iface = ROUTERS[name]["u0"]
        if present:
            wait_step(
                "u0",
                "vtysh -c 'show ip igmp groups'",
                match=rf"{iface}\s+(\S+\s+)?{UNDERLAY_MCAST}",
                desc=f"u0 IGMP has {UNDERLAY_MCAST} on {iface} ({name})",
                timeout=timeout,
            )
        else:
            wait_step(
                "u0",
                f"vtysh -c 'show ip igmp groups' | grep -cE '{iface} +([0-9.]+ +)?{UNDERLAY_MCAST}' || true",
                match="0",
                exact_match=True,
                desc=f"u0 IGMP no longer has {UNDERLAY_MCAST} on {iface} ({name})",
                timeout=timeout,
            )


section("Disable offloads and wait for underlay addresses")

step("u0", "sysctl -w net.ipv4.ip_forward=1")
step("u0", "sysctl -w net.ipv4.conf.all.rp_filter=0")
step("u0", "sysctl -w net.ipv4.conf.default.rp_filter=0")
step("u0", "sysctl -w net.ipv4.conf.all.send_redirects=0")

for name, cfg in ROUTERS.items():
    step(name, "ethtool -K eth0 rx off tx off || true")
    # Routers forward IP, as they would beside a routing daemon. The
    # test sends no overlay unicast into the multicast-remote tunnel: the
    # tunnel has no next-hop address, so every peer would accept a unicast
    # packet meant for another and route it back into the tunnel.
    step(name, "sysctl -w net.ipv4.ip_forward=1")
    step(name, "sysctl -w net.ipv4.conf.all.rp_filter=0")
    step(name, "sysctl -w net.ipv4.conf.eth0.rp_filter=0")
    step(name, "sysctl -w net.ipv4.conf.all.send_redirects=0")
    wait_step(
        name,
        "ip -br addr show dev eth0",
        match=cfg["underlay"],
        desc=f"{name} underlay address {cfg['underlay']}",
        timeout=30,
    )

for ifname, addr in (
    ("eth0", "10.0.0.1"),
    ("eth1", "10.0.1.1"),
    ("eth2", "10.0.2.1"),
    ("eth3", "10.0.3.1"),
):
    step("u0", f"ethtool -K {ifname} rx off tx off || true")
    step("u0", f"sysctl -w net.ipv4.conf.{ifname}.rp_filter=0")
    wait_step(
        "u0",
        f"ip -br addr show dev {ifname}",
        match=addr,
        desc=f"u0 {ifname} address {addr}",
        timeout=30,
    )

setup_host_lan(step, wait_step)

section("Underlay unicast reachability through u0")

for src in ROUTERS:
    for dst, dcfg in ROUTERS.items():
        if src == dst:
            continue
        wait_step(
            src,
            f"ping -c1 -W2 {dcfg['underlay']}",
            match="1 received",
            desc=f"{src} ping underlay {dst} ({dcfg['underlay']})",
            timeout=20,
        )

section("Create mGRE tunnels (multicast underlay remote)")

for name, cfg in ROUTERS.items():
    # Linux always creates a fallback gre0 (remote any / local any). If the
    # overlay /24 lands on that device, routes prefer it over mgre0 and the
    # multicast-remote tunnel never carries traffic. Flush and down gre0 so
    # it cannot own the overlay subnet; delete any leftover mgre0 from a
    # prior run before recreating it. (Hence GRE_DEV=mgre0 instead of trying
    # to reconfigure the kernel's built-in gre0.)
    step(name, "ip addr flush dev gre0 2>/dev/null || true")
    step(name, "ip link set gre0 down 2>/dev/null || true")
    step(name, f"ip link del {GRE_DEV} 2>/dev/null || true")
    # This is the defining difference from the other mGRE modes: remote
    # is a multicast group address, not a unicast peer or 0.0.0.0.
    # "ip tunnel" also sets ikey/okey to the group, the same on every
    # router.
    step(
        name,
        f"ip tunnel add {GRE_DEV} mode gre "
        f"local {cfg['underlay']} remote {UNDERLAY_MCAST} ttl 64",
    )
    step(name, f"ip addr add {cfg['overlay']}/24 dev {GRE_DEV}")
    step(name, f"ip link set {GRE_DEV} multicast on")
    step(name, f"ip link set {GRE_DEV} up")
    wait_step(
        name,
        f"ip -br link show {GRE_DEV}",
        match="UP",
        desc=f"{name} {GRE_DEV} is UP",
    )
    wait_step(
        name,
        f"ip -d link show {GRE_DEV}",
        match=UNDERLAY_MCAST,
        desc=f"{name} {GRE_DEV} remote is {UNDERLAY_MCAST}",
    )
    # The kernel joins the group on the underlay interface when the
    # device comes up; nrlsmf is not running yet.
    wait_step(
        name,
        "ip maddr show dev eth0",
        match=f"inet  {UNDERLAY_MCAST}",
        desc=f"{name} kernel joined {UNDERLAY_MCAST} on eth0",
        timeout=10,
    )

section("[flooding] Underlay: nrlsmf rmerge on u0 floods multicast to every LAN")

# This nrlsmf instance is u0's own, independent of the overlay instances
# on r0..r3. It only relays multicast between u0's four LANs.
step(
    "u0",
    "nrlsmf debug 4 "
    "instance smf-u0-underlay "
    f"rmerge {U0_IFACES} "
    "&> nrlsmf-u0-underlay.log &",
)
wait_step(
    "u0",
    'pgrep -f "[n]rlsmf.*instance smf-u0-underlay" >/dev/null && echo running || echo stopped',
    match="running",
    desc="u0 underlay nrlsmf running",
    timeout=20,
)
wait_step(
    "u0",
    'grep "regular group" nrlsmf-u0-underlay.log',
    match="merge",
    desc="u0 nrlsmf log shows merge group",
    timeout=20,
)
check_common_show("u0", "smf-u0-underlay", group_name="merge")

section("[flooding] Overlay multicast across mGRE (before overlay nrlsmf)")


def send_probe(name, count=1):
    step(
        name,
        f"ping -c{count} -i0.2 -t1 -W1 -I {GRE_DEV} {PROBE_MCAST} >/dev/null 2>&1 || true",
    )


for src, scfg in ROUTERS.items():
    # Count only src's probe on each other router's tunnel device.
    receivers = [dst for dst in ROUTERS if dst != src]
    for dst in receivers:
        step(
            dst,
            f"timeout 10 tcpdump -nn -l -i {GRE_DEV} "
            f"'icmp and src host {scfg['overlay']} and dst host {PROBE_MCAST}' "
            f"> probe-from-{src}.txt 2>/dev/null &",
        )
    # tcpdump takes about a second to start capturing.
    time.sleep(2)
    send_probe(src, PROBE_PKTS)
    time.sleep(1)
    for dst in receivers:
        out = step(dst, f"grep -c ' > {PROBE_MCAST}' probe-from-{src}.txt || true")
        m = re.search(r"\d+", out)
        got = int(m.group(0)) if m else 0
        test_step(
            got >= PROBE_PKTS,
            f"{dst} receives {src}'s overlay multicast on {GRE_DEV} "
            f"({got} packets, want at least {PROBE_PKTS})",
        )

section("Start overlay nrlsmf classic flooding on mGRE (no ujoin, no map)")

# FRR IGMP on each host LAN; only elastic (with-frr) reads it.
enable_host_igmp(step, wait_step, ROUTERS)

for name in ROUTERS:
    step(
        name,
        "nrlsmf debug 4 "
        f"instance {inst(name)} "
        f"add overlay,cf,{ROUTER_HOST_IFACE},{GRE_DEV} "
        f"layered {GRE_DEV} "
        "&> nrlsmf-mgre-mcast.log &",
    )
    wait_step(
        name,
        f'pgrep -f "[n]rlsmf.*instance {inst(name)}" >/dev/null && echo running || echo stopped',
        match="running",
        desc=f"{name} nrlsmf running on {GRE_DEV}",
        timeout=20,
    )
    wait_step(
        name,
        'grep "regular group" nrlsmf-mgre-mcast.log',
        match="overlay",
        desc=f"{name} nrlsmf log shows overlay group",
        timeout=20,
    )

section("nrlsmf --cli show tunnel / neighbors / config (multicast-underlay remote)")

for name, cfg in ROUTERS.items():
    check_common_show(name, inst(name), group_name="overlay", ifaces=(ROUTER_HOST_IFACE, GRE_DEV))
    check_show_tunnel(
        name, inst(name), GRE_DEV,
        local=cfg["underlay"],
        remotes=[UNDERLAY_MCAST],
        overlay_ip=cfg["overlay"],
        want_c=False,
    )
    # Device remote is the underlay group. NOARP, so no per-peer overlay neigh.
    check_show_neighbors(
        name, inst(name), GRE_DEV,
        remotes=[UNDERLAY_MCAST],
        min_count=1,
    )
    cli_cmd(name, "show tunnel config", inst(name))
    check_show_tunnel_config(
        name, inst(name), GRE_DEV, "multicast",
        inject=[UNDERLAY_MCAST],
        groups={},
    )

section("[flooding cf] Overlay multicast: h0 -> SMF -> h1/h2/h3")

start_overlay_mcast_servers(step, RECV_HOSTS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, RECV_HOSTS)
check_wire("flooding cf")
check_hosts("flooding cf")

section("[flooding cf] Every host sends and receives the same group")

check_all_host_mcast(
    step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "multicast underlay",
)

section("[flooding elastic] Runtime with-frr + elastic overlay")

start_overlay_mcast_servers(step, RECV_HOSTS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
for name in RECV_HOSTS:
    router = "r" + name[1:]
    wait_igmp_group(wait_step, router, OVERLAY_MCAST)
for name in ROUTERS:
    cli_cmd(name, "with-frr", inst(name))
    cli_cmd(name, "elastic overlay", inst(name))
    check_group_elastic(
        name, inst(name), "overlay", enabled=True,
        ifaces=(ROUTER_HOST_IFACE, GRE_DEV),
    )

# Every member router acknowledges r0 over the group-remote tunnel, so
# r0 forwards the flow on it.
wait_oif_status(
    SENDER, inst(SENDER), OVERLAY_MCAST, GRE_DEV, "FORWARD",
    src=SOURCE_HOST_ADDR, timeout=40,
)


def check_relays(label, timeout=30):
    """Every other router acknowledges SENDER's flow over the tunnel."""
    want = sorted(cfg["underlay"] for n, cfg in ROUTERS.items() if n != SENDER)
    relays = []
    deadline = time.time() + timeout
    while time.time() < deadline:
        rows = show_json(SENDER, "show groups memberships", inst(SENDER)) or []
        relays = []
        for row in rows:
            if (isinstance(row, dict) and row.get("MCastAddr") == OVERLAY_MCAST
                    and row.get("Interface") == GRE_DEV):
                relays = sorted(row.get("DownstreamRelays") or [])
        if relays == want:
            break
        time.sleep(2)
    test_step(
        relays == want,
        f"[{label}] {SENDER} {GRE_DEV} downstream relays are {relays} (want {want})",
    )


check_relays("flooding elastic")
check_wire("flooding elastic")
check_hosts("flooding elastic")


def r3_tunnel_down():
    step("r3", f"ip link set {GRE_DEV} down")
    wait_step(
        "r3",
        f"ip maddr show dev eth0 | grep -c '{UNDERLAY_MCAST}' || true",
        match="0",
        exact_match=True,
        desc=f"r3 kernel left {UNDERLAY_MCAST} on eth0",
        timeout=10,
    )


def r3_tunnel_up():
    step("r3", f"ip link set {GRE_DEV} up")
    wait_step(
        "r3",
        "ip maddr show dev eth0",
        match=f"inet  {UNDERLAY_MCAST}",
        desc=f"r3 kernel joined {UNDERLAY_MCAST} on eth0 again",
        timeout=10,
    )


section("[flooding leave] r3's tunnel down: h3 gets nothing, the others keep it")

r3_tunnel_down()
time.sleep(4)
# u0 still floods the group onto r3's LAN; r3 no longer takes it in.
check_wire("flooding leave", unchecked=("r3",))
check_hosts("flooding leave", absent=("h3",))

section("[flooding rejoin] r3's tunnel back up: h3 recovers")

r3_tunnel_up()
time.sleep(8)
check_wire("flooding rejoin")
check_hosts("flooding rejoin")

section("[pim] Underlay: stop u0's flooding nrlsmf, run PIM-SM (u0 is the RP)")

step("u0", 'pkill -f "[n]rlsmf.*instance smf-u0-underlay" || true')
flooding_stopped = time.time()
wait_step(
    "u0",
    'pgrep -f "[n]rlsmf.*instance smf-u0-underlay" >/dev/null && echo running || echo stopped',
    match="stopped",
    desc="u0 underlay nrlsmf stopped",
    timeout=15,
)
# pimd has run on u0 from the start (u0/etc.frr/daemons) with no PIM or
# IGMP interface, so it did nothing during the flooding phase.
wait_step(
    "u0",
    "pgrep -x pimd >/dev/null && echo running || echo stopped",
    match="running",
    desc="u0 pimd is running",
    timeout=15,
)
u0_cfg = f"-c 'configure terminal' -c 'ip pim rp {U0_RP} {UNDERLAY_MCAST}/32' "
for cfg in ROUTERS.values():
    u0_cfg += f"-c 'interface {cfg['u0']}' -c 'ip pim' -c 'ip igmp' -c 'exit' "
step("u0", f"vtysh {u0_cfg}")
wait_step(
    "u0",
    "vtysh -c 'show ip pim rp-info'",
    match=U0_RP,
    desc=f"u0 pimd has {U0_RP} as the RP",
    timeout=15,
)
for cfg in ROUTERS.values():
    wait_step(
        "u0",
        "vtysh -c 'show ip pim interface'",
        match=cfg["u0"],
        desc=f"u0 PIM on {cfg['u0']}",
        timeout=30,
    )
wait_u0_joins(ROUTERS)


def u0_routes_offlink_sender(name, timeout=20):
    """True once u0 routes name's GRE to the group as its own (S,G).

    name is not on the RP's link, so pimd learns it only from the
    kernel's wrong-interface reports. The probe makes name send GRE to
    the group even if nothing else is.
    """
    src = ROUTERS[name]["underlay"]
    deadline = time.time() + timeout
    while time.time() < deadline:
        send_probe(name)
        for line in step("u0", "ip mroute show").splitlines():
            # A routed entry: resolved, with at least one outgoing vif.
            # An unresolved entry also lists the (S,G), with no Oifs.
            if (f"({src},{UNDERLAY_MCAST})" in line and "State: resolved" in line
                    and re.search(r"Oifs:\s+(?!State:)\S", line)):
                return True
    return False


def check_offlink_preconditions(name):
    """What u0 needs before it can route name as a sender: name's GRE
    to the group reaches u0, and pimd has the group's (*,G). Without
    them a missing (S,G) is a failure, not a missing kernel feature."""
    cfg = ROUTERS[name]
    step(
        name,
        f"ping -c40 -i0.2 -t1 -W1 -I {GRE_DEV} {PROBE_MCAST} >/dev/null 2>&1 &",
    )
    n = count_gre_pkts(
        step, "u0", cfg["u0"],
        f"src host {cfg['underlay']} and dst host {UNDERLAY_MCAST}", window_s=WINDOW_S,
    )
    step(name, "pkill -f '[p]ing -c40 -i0.2' || true")
    gre_ok = test_step(
        n > 0,
        f"[pim] {name}'s GRE to {UNDERLAY_MCAST} reaches u0 on {cfg['u0']} ({n} in {WINDOW_S}s)",
    )
    star_g = False
    try:
        raw = step("u0", "vtysh -c 'show ip mroute json'")
        data = json.loads(raw[raw.index("{"):])
        star_g = "*" in (data.get(UNDERLAY_MCAST) or {})
    except ValueError:
        pass
    rp_ok = test_step(star_g, f"[pim] u0 pimd has (*,{UNDERLAY_MCAST})")
    return gre_ok and rp_ok


def pim_phase():
    section("[pim] u0 routes every sender that is not on the RP's link")

    offlink = [name for name in ROUTERS if name != SENDER]
    routed = {name: u0_routes_offlink_sender(name) for name in offlink}
    if not all(routed.values()):
        if not all(check_offlink_preconditions(n) for n in offlink if not routed[n]):
            return
        if any(routed.values()):
            test_step(False, f"[pim] u0 routes some senders off the RP's link but not all: {routed}")
            return
        step("u0", "ip -s mroute show")
        step("u0", "vtysh -c 'show version'")
        test_step(
            True,
            "SKIP: PIM underlay phase: u0 (FRR pimd) never routes a sender "
            "that is not on the RP's link (no IGMPMSG_WRVIFWHOLE from this "
            "kernel and no WRONGVIF fallback in this pimd)",
        )
        return

    section("[pim cf] u0 forwards the group to every LAN that joined")

    check_wire("pim")
    check_hosts("pim")
    step("u0", "vtysh -c 'show ip mroute'")

    section("[pim elastic] Every other router acknowledges over the PIM underlay")

    # Acknowledgements from the flooding underlay last ACK_TIMEOUT_S
    # after it stopped; any relay listed after that came over PIM.
    left = flooding_stopped + ACK_TIMEOUT_S + 5 - time.time()
    if left > 0:
        time.sleep(left)
    check_relays("pim elastic")

    section("[pim leave] r3's tunnel down: u0 stops sending the group to r3's LAN")

    r3_tunnel_down()
    # IGMP leave, then u0's last member query.
    wait_u0_joins(("r3",), present=False)
    time.sleep(4)
    check_wire("pim leave", absent=("r3",))
    check_hosts("pim leave", absent=("h3",))

    section("[pim rejoin] r3's tunnel back up: u0 sends to r3's LAN again")

    r3_tunnel_up()
    wait_u0_joins(("r3",))
    time.sleep(8)
    check_wire("pim rejoin")
    check_hosts("pim rejoin")

    section("[pim] Every host sends and receives the same group")

    check_all_host_mcast(
        step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "PIM underlay",
    )


pim_phase()

section("Cleanup")

cleanup_iperf(step, RECV_HOSTS)
for name in ROUTERS:
    step(name, "pkill nrlsmf || true")
    wait_step(
        name,
        "pgrep -x nrlsmf >/dev/null && echo running || echo stopped",
        match="stopped",
        desc=f"{name} nrlsmf stopped",
        timeout=15,
    )
