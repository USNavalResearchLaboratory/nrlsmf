"""Multipoint GRE plus a second layered path (a shared Ethernet LAN).

Topology (shared with other tests in this directory, plus the "side"
LAN that only this test addresses):

                              +-------+
        h0 -- r0 -- lan0 -----+       |
        h1 -- r1 -- lan1 -----+  u0   |  (underlay: routes ordinary IP between the LANs)
        h2 -- r2 -- lan2 -----+       |
        h3 -- r3 -- lan3 -----+       |
                              +-------+
        r0, r1, r2, r3 -- side (eth2, 10.200.0.0/24)

Each router reaches the others two ways: directly on the side LAN, and
over one mGRE interface (gre1) across u0. Both are SMF interfaces in
one group, both are ``layered``, and the side LAN is an ``igmpProxy``
interface. nrlsmf runs ``elastic`` with ``with-frr``; each router's
host LAN (eth1) is an FRR ``ip igmp`` interface only. h0 sends, and
h1/h2/h3 receive.

What to expect
--------------
``layered`` keeps a packet that arrives on gre1 from going back out of
gre1, and one that arrives on the side LAN from going back onto it. It
does not stop a packet that arrives on the side LAN from going out of
gre1. With both paths up, a router that gets the side LAN copy before
the gre1 copy forwards it into gre1 to every peer, the sender's router
included. That router has already seen the packet and drops it as a
duplicate. This copy back is how SMF flooding works over two paths.
Elastic multicast keeps it limited: once the flow has settled, each
peer sends at most about 1 pps of it back. Before that, a router can
briefly take a peer's gre1 copy as its upstream and ack that peer, and
the peer then sends the flow into gre1 at the full rate, to every peer,
until that ack times out. The test allows for that by measuring a few
windows and checking the first settled one.

With the side LAN down on every router, gre1 is the only path. Nothing
may come back to the sender's router over gre1, and every host must
still get the full rate. When the side LAN comes back up, nrlsmf must
forward on it again.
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
from four_peer_hosts import RECV_HOSTS
from four_peer_hosts import cleanup_iperf
from four_peer_hosts import count_gre_pkts
from four_peer_hosts import count_overlay_mcast_pkts
from four_peer_hosts import enable_host_igmp
from four_peer_hosts import setup_host_lan
from four_peer_hosts import start_host_mcast_client
from four_peer_hosts import start_overlay_mcast_servers
from four_peer_hosts import wait_igmp_group
from four_peer_hosts import wait_overlay_mcast_receivers
from smf_cli import check_show_tunnel_config
from smf_cli import cli_cmd

# Underlay LAN addressing (matches */etc.frr/frr.conf). "u0" is the u0
# interface toward that router's LAN.
ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1", "side": "10.200.0.1", "u0": "eth0"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2", "side": "10.200.0.2", "u0": "eth1"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3", "side": "10.200.0.3", "u0": "eth2"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4", "side": "10.200.0.4", "u0": "eth3"},
}
SENDER = "r0"

OVERLAY_MCAST = "239.0.0.1"
GRE_DEV = "gre1"
SIDE_DEV = "eth2"
# Inner IPv4 destination of a GRE packet with no key: 20-byte outer
# header, 4-byte GRE header, then the inner destination at offset 16.
GRE_DATA = "ip[40:4] = 0xef000001"
WINDOW_S = 4
# h0 sends 8 pps, so a host gets about 32 packets in WINDOW_S.
MIN_RX = 24
# Elastic limit: about 1 pps from each peer, plus one at each window edge.
MAX_BACK = (len(ROUTERS) - 1) * (WINDOW_S + 1)
# Windows to measure before the copy back must have settled.
SETTLE_TRIES = 4


def inst(name):
    return f"smf-{name}"


def gre_data_counts():
    """Data GRE each router sends, and data GRE back to the sender's router."""
    sent = {}
    for name, cfg in ROUTERS.items():
        sent[name] = count_gre_pkts(
            step, "u0", cfg["u0"],
            f"src host {cfg['underlay']} and {GRE_DATA}", window_s=WINDOW_S,
        )
    sender = ROUTERS[SENDER]
    back = count_gre_pkts(
        step, "u0", sender["u0"],
        f"dst host {sender['underlay']} and {GRE_DATA}", window_s=WINDOW_S,
    )
    return sent, back


def host_rx():
    return {
        h: count_overlay_mcast_pkts(step, h, OVERLAY_MCAST, window_s=WINDOW_S)
        for h in RECV_HOSTS
    }


def check_hosts(label):
    rx = host_rx()
    test_step(
        all(n >= MIN_RX for n in rx.values()),
        f"{label}: every host gets the full rate ({rx}, want at least {MIN_RX} in {WINDOW_S}s)",
    )


section("Disable offloads and wait for underlay addresses")

step("u0", "sysctl -w net.ipv4.ip_forward=1")

for name, cfg in ROUTERS.items():
    for ifname in ("eth0", SIDE_DEV):
        step(name, f"ethtool -K {ifname} rx off tx off || true")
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

section("Underlay and side LAN reachability")

for name, cfg in ROUTERS.items():
    step(name, f"ip addr add {cfg['side']}/24 dev {SIDE_DEV}")
    step(name, f"ip link set {SIDE_DEV} up")

for src in ROUTERS:
    for dst, dcfg in ROUTERS.items():
        if src == dst:
            continue
        for path in ("underlay", "side"):
            wait_step(
                src,
                f"ping -c1 -W2 {dcfg[path]}",
                match="1 received",
                desc=f"{src} ping {path} {dst} ({dcfg[path]})",
                timeout=20,
            )

section("Create multipoint GRE tunnels with static NBMA neighbors")

for name, cfg in ROUTERS.items():
    step(name, "ip addr flush dev gre0 2>/dev/null || true")
    step(name, "ip link set gre0 down 2>/dev/null || true")
    step(name, f"ip link del {GRE_DEV} 2>/dev/null || true")
    step(
        name,
        f"ip link add name {GRE_DEV} type gre "
        f"local {cfg['underlay']} remote 0.0.0.0 ttl 64",
    )
    step(name, f"ip addr add {cfg['overlay']}/24 dev {GRE_DEV}")
    step(name, f"ip link set {GRE_DEV} multicast on")
    step(name, f"ip link set {GRE_DEV} up")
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

section("Host LAN IGMP and application multicast")

enable_host_igmp(step, wait_step, ROUTERS)
start_overlay_mcast_servers(step, RECV_HOSTS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
for name in ("r1", "r2", "r3"):
    wait_igmp_group(wait_step, name, OVERLAY_MCAST)

section("Start nrlsmf elastic on the side LAN and mGRE, both layered")

for name, cfg in ROUTERS.items():
    step(
        name,
        "nrlsmf debug 4 "
        f"instance {inst(name)} "
        f"add overlay,cf,{SIDE_DEV},{GRE_DEV} "
        "elastic overlay with-frr "
        f"igmpProxy {SIDE_DEV} "
        f"layered {SIDE_DEV},{GRE_DEV} "
        f"map {GRE_DEV},{cfg['underlay']},dynamic "
        "&> nrlsmf-second-path.log &",
    )
    wait_step(
        name,
        f'pgrep -af "nrlsmf.*instance {inst(name)}"',
        match=inst(name),
        desc=f"{name} nrlsmf running on {SIDE_DEV} and {GRE_DEV}",
        timeout=20,
    )
    check_show_tunnel_config(name, inst(name), GRE_DEV, "dynamic", groups={})

wait_overlay_mcast_receivers(wait_step, RECV_HOSTS)
# A host member behind r1 makes r1 pull the group in on its igmpProxy
# interface.
wait_step(
    "r1",
    f"ip -4 addr show dev {SIDE_DEV}",
    match=OVERLAY_MCAST,
    desc=f"r1 joins {OVERLAY_MCAST} on igmpProxy {SIDE_DEV}",
    timeout=30,
)

section("Both paths up: the copy back over mGRE stays at the elastic limit")

# A router can briefly take a peer's gre1 copy as its upstream and ack
# that peer, which then sends the flow into gre1 at the full rate until
# the ack times out. So measure a few windows and go by the first one
# that shows the settled flow.
time.sleep(8)
backs = []
for _ in range(SETTLE_TRIES):
    sent, back = gre_data_counts()
    backs.append(back)
    if back <= MAX_BACK:
        break
test_step(
    back <= MAX_BACK,
    f"both paths up: data GRE back to {SENDER} per {WINDOW_S}s window {backs}, "
    f"want at most {MAX_BACK} (about 1 pps per peer) once settled; "
    f"data GRE sent per router {sent}",
)
check_hosts("both paths up")

section("Side LAN down on every router: nothing comes back over mGRE")

for name in ROUTERS:
    step(name, f"ip link set {SIDE_DEV} down")
time.sleep(8)
sent, back = gre_data_counts()
test_step(
    back == 0,
    f"side LAN down: no data GRE back to {SENDER} (got {back} in {WINDOW_S}s; "
    f"data GRE sent per router {sent})",
)
test_step(
    sent[SENDER] >= MIN_RX,
    f"side LAN down: {SENDER} sends the data over {GRE_DEV} ({sent[SENDER]} in {WINDOW_S}s, "
    f"want at least {MIN_RX})",
)
check_hosts("side LAN down")

section("Side LAN back up: nrlsmf forwards on it again")

for name in ROUTERS:
    step(name, f"ip link set {SIDE_DEV} up")
for name in ROUTERS:
    wait_step(
        name,
        f"ip -br link show {SIDE_DEV}",
        match="UP",
        desc=f"{name} {SIDE_DEV} is UP again",
        timeout=20,
    )
cli_cmd("r1", "show interface", inst("r1"))
# Elastic needs a little while to bring the side LAN back to the full
# rate, so look a few windows in a row.
side_counts = []
for _ in range(6):
    side_counts.append(
        count_overlay_mcast_pkts(step, "r1", OVERLAY_MCAST, iface=SIDE_DEV, window_s=WINDOW_S)
    )
    if side_counts[-1] >= MIN_RX:
        break
test_step(
    side_counts[-1] >= MIN_RX,
    f"side LAN up: r1 gets the full rate on {SIDE_DEV} again "
    f"(per {WINDOW_S}s window: {side_counts}, want at least {MIN_RX})",
)
check_hosts("side LAN back up")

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
