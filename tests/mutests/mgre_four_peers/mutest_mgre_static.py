"""Example: multipoint GRE (static NBMA) + nrlsmf CF among four routers.

Topology (shared with other tests in this directory):

                              +-------+
        h0 -- r0 -- lan0 -----+       |
        h1 -- r1 -- lan1 -----+  u0   |  (underlay: routes ordinary IP between the LANs)
        h2 -- r2 -- lan2 -----+       |
        h3 -- r3 -- lan3 -----+       |
                              +-------+

What "static NBMA mGRE" means here
------------------------------------
A single mGRE interface (kernel `remote 0.0.0.0`) can represent many
remote peers instead of just one, but GRE itself has no way to say
"which peer does this packet go to" -- something else has to answer
that. Here, that something is a plain, hand-built table: each router's
kernel neighbor table (`ip neigh`) maps every other router's *overlay*
tunnel address to that router's *underlay* address, the same way an
ARP table maps an IP to a MAC address on an Ethernet LAN. It's manual
and doesn't scale to large or changing meshes, but it needs no extra
daemon or protocol -- just entries you set once.

(See mutest_mgre_nhrp.py for the alternative where this same table is
filled in dynamically by a routing daemon instead of by hand -- at the
kernel level the two are the same mechanism, just maintained
differently.)

What this example covers
-------------------------
* Underlay: unicast IP between all four routers, routed through u0.
* Overlay: one shared multipoint GRE interface (gre1) on each router,
  all in the same 172.16.0.0/24 overlay subnet.
* Two peer tables, because overlay unicast and overlay multicast are
  resolved differently:
    - Kernel `ip neigh`: overlay unicast address -> underlay address.
      Used by the GRE driver for ordinary overlay ping/unicast.
    - nrlsmf overlay-multicast inject dests, two passes:
        1. Explicit `map gre1,<local>,<peer>` for every other router.
        2. Stop nrlsmf on sender r0 and restart it with
           `map gre1,<local>,dynamic` so the same dests are learned
           from kernel `ip neigh`. Receivers keep their explicit maps.
           Entries that are not tunnel peers are not learned: the
           multicast entries the kernel adds when r0 sends link-local
           multicast on gre1 (each maps a group to itself), and a peer
           entry mapped to r0's own underlay address. Restoring that
           entry's real underlay address learns the peer again.
      `0.0.0.0` remains the kernel wildcard remote (not a send dest).
* nrlsmf classic flooding (`cf`) on each router's host LAN plus gre1.
  Iperf is sourced on h0 and received on h1/h2/h3.

GRE receive with nrlsmf running
---------------------------------
nrlsmf reads GRE with a raw socket to learn each packet's outer source.
That must not change how the kernel receives the tunnel's own traffic:
GRO on gre1 still has to run. To see that, r0 sends UDP to a second
overlay address that it maps to r1, and a tc ingress action on r1's gre1
rewrites that destination to r1's overlay address, fixing only the IP
header checksum. The packet is delivered only if GRO verified its UDP
checksum before tc changed the destination. This is checked before
nrlsmf starts and while it runs.

After the cf overlay-mcast passes, the same nrlsmf processes get
runtime ``with-frr`` and ``elastic overlay`` (maps and grouping stay).
Keep h1 receiving, stop h2/h3, and expect at most 1 pps on the
stopped hosts.

See mutest_gre_p2p.py (point-to-point), mutest_mgre_nhrp.py (NHRP-
resolved mGRE), mutest_mgre_mcast.py (multicast-underlay mGRE), and
mutest_gre_external.py (external/metadata GRE, resolved via routes
instead of this file's neighbor table) for the other GRE tunnel modes.
"""

from munet.mutest.userapi import script_dir
from munet.mutest.userapi import section
from munet.mutest.userapi import step
from munet.mutest.userapi import test_step
from munet.mutest.userapi import wait_step

import sys
import time

sys.path.insert(0, str(script_dir()))
sys.path.insert(0, str(script_dir().parent))
from all_host_mcast import check_all_host_mcast
from all_host_mcast import host_endpoints
from four_peer_hosts import HOST_LANS
from four_peer_hosts import RECV_HOSTS
from four_peer_hosts import ROUTER_HOST_IFACE
from four_peer_hosts import SOURCE_HOST
from four_peer_hosts import SOURCE_HOST_ADDR
from four_peer_hosts import cleanup_iperf
from four_peer_hosts import count_gre_pkts
from four_peer_hosts import count_overlay_mcast_pkts
from four_peer_hosts import enable_host_igmp
from four_peer_hosts import restart_overlay_mcast_servers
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
from smf_cli import wait_em_flow
from smf_cli import wait_em_managed
from smf_cli import wait_oif_status

# Underlay LAN addressing (matches */etc.frr/frr.conf)
ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4"},
}

OVERLAY_MCAST = "239.0.0.1"
# Dedicated name: kernel fallback gre0 (remote any) will steal inbound
# GRE and the overlay subnet if we try to reuse it.
GRE_DEV = "gre1"
LOCAL_SCRIPT = script_dir() / "local_mcast.py"
LINKLOCAL_MCAST = "224.0.0.2"
# Not 5555: nrlsmf treats that port as elastic control.
TEST_PORT = 6000


UDP_SCRIPT = script_dir() / "udp_count.py"
GRO_PROBE_SENT = 10
# A second overlay address that r0 maps to r1. r1 rewrites it to its
# own overlay address after GRO.
GRO_PROBE_DST = "172.16.0.102"


def check_gre_rx_gro(label):
    """r0 sends UDP to GRO_PROBE_DST; r1 rewrites it after GRO and must get it."""
    r1 = ROUTERS["r1"]
    step(
        "r0",
        f"ip neigh replace {GRO_PROBE_DST} lladdr {r1['underlay']} "
        f"nud permanent dev {GRE_DEV}",
    )
    step("r1", f"tc qdisc del dev {GRE_DEV} ingress 2>/dev/null || true")
    step("r1", f"tc qdisc add dev {GRE_DEV} ingress")
    step(
        "r1",
        f"tc filter add dev {GRE_DEV} parent ffff: protocol ip prio 1 "
        f"u32 match ip dst {GRO_PROBE_DST}/32 "
        f"action pedit ex munge ip dst set {r1['overlay']} pipe action csum iph",
    )
    step("r1", "rm -f gro-probe.log")
    step(
        "r1",
        f"python3 {UDP_SCRIPT} recv {TEST_PORT} 4 > gro-probe.log 2>&1 &",
    )
    time.sleep(1)
    step(
        "r0",
        f"python3 {UDP_SCRIPT} send {GRO_PROBE_DST} {TEST_PORT} {GRO_PROBE_SENT}",
    )
    ok, counts = wait_step(
        "r1",
        "cat gro-probe.log",
        match=r"received=(\d+)",
        desc=f"r1 receiver finished ({label})",
        timeout=10,
    )
    got = int(counts[0]) if ok else 0
    csum_errors = step("r1", "nstat -az UdpInCsumErrors | tail -n1")
    test_step(
        got >= GRO_PROBE_SENT - 2,
        f"r1 gets UDP rewritten from {GRO_PROBE_DST} to {r1['overlay']} after GRO "
        f"{label} ({got} of {GRO_PROBE_SENT}; {' '.join(str(csum_errors).split())})",
        target="r1",
    )
    step("r1", f"tc qdisc del dev {GRE_DEV} ingress")
    step("r0", f"ip neigh del {GRO_PROBE_DST} dev {GRE_DEV}")


def learned_remotes(node, instance):
    """Underlay remotes nrlsmf has for GRE_DEV (show tunnel)."""
    rows = show_json(node, "show tunnel", instance) or []
    return {
        r.get("Remote")
        for r in rows
        if isinstance(r, dict) and r.get("Interface") == GRE_DEV
        and r.get("Remote") not in (None, "-", "0.0.0.0")
    }


def wait_learned_remotes(node, instance, want, desc, timeout=15):
    deadline = time.time() + timeout
    have = set()
    while time.time() < deadline:
        have = learned_remotes(node, instance)
        if have == want:
            break
        time.sleep(1)
    test_step(have == want, f"{desc} (got {sorted(have)})", target=node)


section("Disable offloads and wait for underlay addresses")

step("u0", "sysctl -w net.ipv4.ip_forward=1")

for name, cfg in ROUTERS.items():
    step(name, "ethtool -K eth0 rx off tx off || true")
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

section("Create multipoint GRE tunnels with static NBMA neighbors")

for name, cfg in ROUTERS.items():
    step(name, "ip addr flush dev gre0 2>/dev/null || true")
    step(name, "ip link set gre0 down 2>/dev/null || true")
    step(name, f"ip link del {GRE_DEV} 2>/dev/null || true")
    # remote 0.0.0.0: this is what makes the interface multipoint
    # rather than point-to-point -- there's no single fixed peer.
    step(
        name,
        f"ip link add name {GRE_DEV} type gre "
        f"local {cfg['underlay']} remote 0.0.0.0 ttl 64",
    )
    step(name, f"ip addr add {cfg['overlay']}/24 dev {GRE_DEV}")
    step(name, f"ip link set {GRE_DEV} multicast on")
    step(name, f"ip link set {GRE_DEV} up")
    # Static NBMA table: map every other router's overlay address to
    # its underlay address, by hand. This is the "static" half of
    # "static NBMA mGRE" -- an NHRP daemon would maintain these same
    # kinds of entries dynamically instead (see mutest_mgre_nhrp.py).
    for other, ocfg in ROUTERS.items():
        if other == name:
            continue
        step(
            name,
            f"ip neigh replace {ocfg['overlay']} lladdr {ocfg['underlay']} "
            f"nud permanent dev {GRE_DEV}",
        )
    wait_step(
        name,
        f"ip -br link show {GRE_DEV}",
        match="UP",
        desc=f"{name} {GRE_DEV} is UP",
    )

section("Overlay unicast across mGRE (before nrlsmf)")

for src, scfg in ROUTERS.items():
    for dst, dcfg in ROUTERS.items():
        if src == dst:
            continue
        wait_step(
            src,
            f"ping -c1 -W3 -I {scfg['overlay']} {dcfg['overlay']}",
            match="1 received",
            desc=f"{src} ping overlay {dst} ({dcfg['overlay']})",
            timeout=20,
        )

section("GRE receive: GRO before nrlsmf")

check_gre_rx_gro("before nrlsmf")

section("Start nrlsmf classic flooding on mGRE")

# Overlay mcast inject dests: one map per other router's underlay address.
for name, cfg in ROUTERS.items():
    maps = " ".join(
        f"map {GRE_DEV},{cfg['underlay']},{ocfg['underlay']}"
        for other, ocfg in ROUTERS.items()
        if other != name
    )
    step(
        name,
        "nrlsmf debug 4 "
        f"instance smf-{name} "
        f"add overlay,cf,eth1,{GRE_DEV} "
        f"layered {GRE_DEV} "
        f"{maps} "
        "&> nrlsmf-mgre.log &",
    )
    wait_step(
        name,
        f'pgrep -af "nrlsmf.*instance smf-{name}"',
        match=f"smf-{name}",
        desc=f"{name} nrlsmf running on {GRE_DEV}",
        timeout=20,
    )
    wait_step(
        name,
        'grep "regular group" nrlsmf-mgre.log',
        match="overlay",
        desc=f"{name} nrlsmf log shows overlay group",
        timeout=20,
    )

section("nrlsmf --cli show tunnel / neighbors (json, explicit map)")

for name, cfg in ROUTERS.items():
    peers = [ocfg for other, ocfg in ROUTERS.items() if other != name]
    inst = f"smf-{name}"
    check_common_show(name, inst, group_name="overlay", ifaces=("eth1", GRE_DEV))
    check_show_tunnel(
        name, inst, GRE_DEV,
        local=cfg["underlay"],
        remotes=[p["underlay"] for p in peers],
        overlay_ip=cfg["overlay"],
        want_c=True,
    )
    check_show_tunnel_config(
        name, inst, GRE_DEV, "static",
        inject=[p["underlay"] for p in peers], groups={},
    )
    check_show_neighbors(
        name, inst, GRE_DEV,
        remotes=[p["underlay"] for p in peers],
        neighbor_ips=[p["overlay"] for p in peers],
        min_count=3,
        want_c=True,
    )

section("GRE receive: GRO while nrlsmf runs")

check_gre_rx_gro("while nrlsmf runs")

section("[Static] Overlay multicast: h0 -> SMF -> h1/h2/h3 (explicit map)")

RECEIVERS = RECV_HOSTS
start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, RECEIVERS)

section("[Static] Layered mGRE is not sent back out the arrival tunnel")

# h0 is still sending. r1 received the flow on gre1. layered means r1
# does not GRE it back toward r0, which is where u0's eth0 would see it.
r0_ul = ROUTERS["r0"]["underlay"]
r1_ul = ROUTERS["r1"]["underlay"]
r2_ul = ROUTERS["r2"]["underlay"]
back = count_gre_pkts(step, "u0", "eth0", f"dst host {r0_ul}")
test_step(back == 0, f"layered mGRE sent no copy back to r0 (got {back})")

section("[Static] Unlayered mGRE skips only the peer that sent the packet")

step("r1", "pkill nrlsmf || true")
wait_step(
    "r1",
    "pgrep -af nrlsmf || true",
    match="",
    desc="r1 nrlsmf stopped",
    timeout=15,
)
r1_maps = " ".join(
    f"map {GRE_DEV},{r1_ul},{ocfg['underlay']}"
    for other, ocfg in ROUTERS.items()
    if other != "r1"
)
step(
    "r1",
    "nrlsmf debug 4 "
    "instance smf-r1 "
    f"add overlay,cf,eth1,{GRE_DEV} "
    f"{r1_maps} "
    "&> nrlsmf-mgre-nlayer.log &",
)
wait_step(
    "r1",
    'pgrep -af "nrlsmf.*instance smf-r1"',
    match="smf-r1",
    desc="r1 nrlsmf running without layered",
    timeout=20,
)
step("r1", "sleep 1")
back = count_gre_pkts(
    step, "u0", "eth0", f"src host {r1_ul} and dst host {r0_ul}",
)
onward = count_gre_pkts(
    step, "u0", "eth2", f"src host {r1_ul} and dst host {r2_ul}",
)
test_step(back == 0, f"unlayered mGRE did not return the packet to r0 (got {back})")
test_step(onward > 0, f"unlayered mGRE forwarded the packet to r2 (got {onward})")

# Put the layered process back so the rest of this file is unchanged.
step("r1", "pkill nrlsmf || true")
wait_step(
    "r1",
    "pgrep -af nrlsmf || true",
    match="",
    desc="r1 nrlsmf stopped before restore",
    timeout=15,
)
step(
    "r1",
    "nrlsmf debug 4 "
    "instance smf-r1 "
    f"add overlay,cf,eth1,{GRE_DEV} "
    f"layered {GRE_DEV} "
    f"{r1_maps} "
    "&> nrlsmf-mgre.log &",
)
wait_step(
    "r1",
    'pgrep -af "nrlsmf.*instance smf-r1"',
    match="smf-r1",
    desc="r1 nrlsmf restored with layered",
    timeout=20,
)

section("[Static] Every host sends and receives the same group (explicit map)")

check_all_host_mcast(
    step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "explicit map",
)

section("[Static] Overlay multicast: h0 -> SMF -> h1/h2/h3 (r0 map dynamic)")

cleanup_iperf(step, RECEIVERS)
step("r0", "pkill nrlsmf || true")
wait_step(
    "r0",
    "pgrep -af nrlsmf || true",
    match="",
    desc="r0 nrlsmf stopped",
    timeout=15,
)
step(
    "r0",
    "nrlsmf debug 4 "
    "instance smf-r0 "
    f"add overlay,cf,eth1,{GRE_DEV} "
    f"layered {GRE_DEV} "
    f"map {GRE_DEV},{ROUTERS['r0']['underlay']},dynamic "
    "&> nrlsmf-mgre-dynamic.log &",
)
wait_step(
    "r0",
    'pgrep -af "nrlsmf.*instance smf-r0"',
    match="smf-r0",
    desc="r0 nrlsmf running on gre1 (map dynamic)",
    timeout=20,
)
wait_step(
    "r0",
    'grep "regular group" nrlsmf-mgre-dynamic.log',
    match="overlay",
    desc="r0 nrlsmf log shows overlay group",
    timeout=20,
)

section("nrlsmf --cli show tunnel / neighbors (json, r0 map dynamic)")

# Dynamic learns remotes from kernel neigh; Neighbor IP is overlay, Remote is
# underlay. C is only set for explicit map, so it is not required here.
peers_r0 = [ocfg for other, ocfg in ROUTERS.items() if other != "r0"]
check_show_tunnel(
    "r0", "smf-r0", GRE_DEV,
    local=ROUTERS["r0"]["underlay"],
    remotes=[p["underlay"] for p in peers_r0],
    overlay_ip=ROUTERS["r0"]["overlay"],
)
check_show_tunnel_config(
    "r0", "smf-r0", GRE_DEV, "dynamic",
    inject=[p["underlay"] for p in peers_r0], groups={},
)
check_show_neighbors(
    "r0", "smf-r0", GRE_DEV,
    remotes=[p["underlay"] for p in peers_r0],
    neighbor_ips=[p["overlay"] for p in peers_r0],
    min_count=3,
)

section("[Static] map dynamic learns only tunnel peers")

R0_PEERS = {p["underlay"] for p in peers_r0}

# Sending link-local multicast on gre1 makes the kernel add a NOARP entry
# that maps the group to itself.
step(
    "r0",
    f"python3 {LOCAL_SCRIPT} send {GRE_DEV} {LINKLOCAL_MCAST} {TEST_PORT} 1",
)
wait_step(
    "r0",
    f"ip neigh show dev {GRE_DEV} nud all",
    match=f"{LINKLOCAL_MCAST} lladdr {LINKLOCAL_MCAST}",
    desc=f"r0 kernel has a multicast neighbor entry for {LINKLOCAL_MCAST}",
    timeout=10,
)
wait_learned_remotes(
    "r0", "smf-r0", R0_PEERS,
    f"r0 does not learn the {LINKLOCAL_MCAST} entry as a peer",
)

# A peer entry mapped to the router's own underlay address is not a
# usable tunnel destination.
r1 = ROUTERS["r1"]
step(
    "r0",
    f"ip neigh replace {r1['overlay']} lladdr {ROUTERS['r0']['underlay']} "
    f"nud noarp dev {GRE_DEV}",
)
wait_learned_remotes(
    "r0", "smf-r0", R0_PEERS - {r1["underlay"]},
    f"r0 drops r1 when {r1['overlay']} maps to r0's own underlay address",
)
step(
    "r0",
    f"ip neigh replace {r1['overlay']} lladdr {r1['underlay']} "
    f"nud permanent dev {GRE_DEV}",
)
wait_learned_remotes(
    "r0", "smf-r0", R0_PEERS,
    f"r0 learns r1 again when {r1['overlay']} maps to {r1['underlay']}",
)

# A peer stays learned while any of its overlay addresses still maps to
# its underlay address.
R1_EXTRA_OVERLAY = "172.16.0.202"
step(
    "r0",
    f"ip neigh replace {R1_EXTRA_OVERLAY} lladdr {r1['underlay']} "
    f"nud permanent dev {GRE_DEV}",
)
wait_learned_remotes(
    "r0", "smf-r0", R0_PEERS,
    f"r0 still has r1 once {R1_EXTRA_OVERLAY} also maps to {r1['underlay']}",
)
step("r0", f"ip neigh del {R1_EXTRA_OVERLAY} dev {GRE_DEV}")
wait_step(
    "r0",
    f"ip neigh show {R1_EXTRA_OVERLAY} dev {GRE_DEV}",
    match="^$",
    desc=f"r0 kernel has no neighbor entry for {R1_EXTRA_OVERLAY}",
    timeout=10,
)
# The removal is a netlink event; give nrlsmf time to handle it before
# checking that r1 is still there.
time.sleep(2)
wait_learned_remotes(
    "r0", "smf-r0", R0_PEERS,
    f"r0 keeps r1 after {R1_EXTRA_OVERLAY} goes while {r1['overlay']} still maps to it",
)

start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, RECEIVERS)

section("[Static] Every host sends and receives the same group (map dynamic)")

check_all_host_mcast(
    step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "map dynamic",
)
start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)

KEEP_RECV = ("h1",)
IDLE_RECV = ("h2", "h3")
EM_WINDOW_S = 2.0
EM_IDLE_MAX_PPS = 1


section("[Static] Host IGMP on eth1; h0 joins 239.0.0.1")

# h0 is the sender; join 239.0.0.1 the same way h1/h2/h3 do so r0
# eth1 is an IGMP host LAN and with-frr sees a local member.
start_overlay_mcast_servers(step, (SOURCE_HOST,), OVERLAY_MCAST)
enable_host_igmp(step, wait_step, ROUTERS)
for name in ROUTERS:
    wait_igmp_group(wait_step, name, OVERLAY_MCAST)

section("[Static] Runtime with-frr + elastic overlay")

# Same running CF processes. Maps, layered gre1, and overlay grouping
# stay. with-frr starts FRR IGMP polling; elastic overlay turns on EM.
for name in ROUTERS:
    inst = f"smf-{name}"
    cli_cmd(name, "with-frr", inst)
    cli_cmd(name, "elastic overlay", inst)
    check_group_elastic(
        name, inst, "overlay", enabled=True,
        ifaces=(ROUTER_HOST_IFACE, GRE_DEV),
    )

section("[Static] Sender only: outbound stays Limit")

# Drop receiver joins. h0's client keeps sending, so the flow stays
# in the table and every outbound iface is L.
for name in list(RECEIVERS) + [SOURCE_HOST]:
    step(name, "pkill -f '[i]perf -u -T 4 -i 1 -s' || true")
wait_oif_status(
    "r0", "smf-r0", OVERLAY_MCAST, GRE_DEV, "LIMIT",
    src=SOURCE_HOST_ADDR, timeout=40,
)

section("[Static] Receivers move outbound to Forward")

start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_overlay_mcast_servers(step, (SOURCE_HOST,), OVERLAY_MCAST)
wait_oif_status(
    "r0", "smf-r0", OVERLAY_MCAST, GRE_DEV, "FORWARD",
    src=SOURCE_HOST_ADDR, timeout=40,
)
wait_oif_status(
    "r1", "smf-r1", OVERLAY_MCAST, ROUTER_HOST_IFACE, "FORWARD",
    src=SOURCE_HOST_ADDR, timeout=40,
)

section("[Static] EM ack/forwarding state")

# r1 has a local IGMP member (h1): it must ACK upstream so r0 FORWARDs
# on gre1. The flow default is usually LIMIT; oif FwdStatus is the
# per-iface token-bucket status after EM_ACK (show groups details).
wait_em_flow("r1", "smf-r1", OVERLAY_MCAST, ack="yes", status="ACTIVE", timeout=20)
wait_em_flow("r0", "smf-r0", OVERLAY_MCAST, ack="yes", timeout=20)
wait_em_managed("r1", "smf-r1", ROUTER_HOST_IFACE, OVERLAY_MCAST, timeout=20)

section("[Static] Overlay mcast after elastic")
# New h1 iperf log so grep cannot match CF-era lines.
restart_overlay_mcast_servers(step, KEEP_RECV, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, KEEP_RECV)

section("[Static] Stop h2/h3; keep h1")

for name in IDLE_RECV:
    step(name, "pkill iperf || true")

time.sleep(6)
wait_step(
    "h1",
    "tail -n1 iperf-h1-server.log",
    match="8 pps",
    desc="h1 still receiving application multicast at 8 pps after elastic",
    timeout=30,
)

for name in IDLE_RECV:
    n = count_overlay_mcast_pkts(step, name, OVERLAY_MCAST, window_s=EM_WINDOW_S)
    pps = n / EM_WINDOW_S
    test_step(
        pps <= EM_IDLE_MAX_PPS,
        f"{name} non-receiver overlay mcast {pps:.1f} pps (at most {EM_IDLE_MAX_PPS})",
        target=name,
    )

section("Cleanup")

cleanup_iperf(step, RECEIVERS)
for name in ROUTERS:
    step(name, "pkill nrlsmf || true")
    wait_step(
        name,
        "pgrep -af nrlsmf || true",
        match="",
        desc=f"{name} nrlsmf stopped",
        timeout=15,
    )

test_step(True, "mGRE NBMA four-router mutest completed")
