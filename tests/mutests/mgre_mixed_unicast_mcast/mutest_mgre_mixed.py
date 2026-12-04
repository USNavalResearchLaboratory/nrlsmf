"""Example: mGRE with mixed underlay multicast and unicast peers.

Topology:

         h0 -- r0 -- lan0 --\\     mcast-capable
         h1 -- r1 -- lan1 ---\\
         h2 -- r2 -- lan2 ---- u0   (rmerge eth0,eth1,eth2 only)
         h3 -- r3 -- lan3 ---/     unicast-only
         h4 -- r4 -- lan4 --/

All five routers share one wildcard-remote mGRE interface (gre1,
remote 0.0.0.0) on 172.16.0.0/24. Overlay unicast uses kernel
ip neigh. Overlay multicast inject is mixed:

* r0/r1/r2 join underlay group 239.1.1.1 (ujoin on eth0) and map that
  group as one inject dest, plus explicit unicast maps to r3 and r4.
* r3/r4 do not join the group; they map every other router as a
  unicast inject dest.

gre1 is layered so a packet received on the tunnel is not flooded
back out gre1 (unicast-only routers do not re-inject to the mcast
set). Traffic that arrives on eth1 is still injected onto gre1.
The overlay-multicast section captures GRE leaving r0 eth0 and
checks 8 overlay pps become 24 GRE (8 to 239.1.1.1, 8 to r3, 8 to r4).

After that CF pass, the same overlay nrlsmf processes get runtime
``with-frr`` and ``elastic overlay``. Two keeper cases:

* Multicast-underlay neighbor h1 at 8 pps; stop h2/h3/h4 (at most 1 pps).
* Then unicast-only neighbor h3 at 8 pps; stop h1/h2/h4 (at most 1 pps).

u0 unicasts among all five LANs. Its nrlsmf rmerge is only on
eth0,eth1,eth2 so underlay multicast never reaches r3/r4. That nrlsmf
instance is a PIM stand-in only; it is not part of the overlay.
"""

from datetime import datetime
from datetime import timedelta

from munet.mutest.userapi import get_target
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
from mixed_hosts import HOST_LANS
from mixed_hosts import RECV_HOSTS
from mixed_hosts import ROUTER_HOST_IFACE
from mixed_hosts import SOURCE_HOST
from mixed_hosts import SOURCE_HOST_ADDR
from mixed_hosts import cleanup_iperf
from mixed_hosts import count_overlay_mcast_pkts
from mixed_hosts import enable_host_igmp
from mixed_hosts import restart_overlay_mcast_servers
from mixed_hosts import setup_host_lan
from mixed_hosts import start_host_mcast_client
from mixed_hosts import start_overlay_mcast_servers
from mixed_hosts import wait_igmp_group
from mixed_hosts import wait_overlay_mcast_receivers
from smf_cli import check_common_show
from smf_cli import check_group_elastic
from smf_cli import check_show_neighbors
from smf_cli import check_show_tunnel
from smf_cli import check_show_tunnel_config
from smf_cli import cli_cmd
from smf_cli import wait_em_flow
from smf_cli import wait_em_managed
from smf_cli import wait_oif_status

ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4"},
    "r4": {"underlay": "10.0.4.2", "overlay": "172.16.0.5"},
}

MCAST_ROUTERS = ("r0", "r1", "r2")
UCAST_ONLY = ("r3", "r4")

UNDERLAY_MCAST = "239.1.1.1"
OVERLAY_MCAST = "239.0.0.1"
GRE_DEV = "gre1"
U0_MCAST_IFACES = "eth0,eth1,eth2"
GRE_DUMP = "tcpdump-r0-eth0-gre.log"
GRE_WINDOW_S = 1.0
GRE_PPS = 8
GRE_PPS_SLOP = 2


def gre_dest_counts(path, window_s=GRE_WINDOW_S):
    """Count GRE dests in the first ``window_s`` seconds of a tcpdump log."""
    samples = []
    for ln in path.read_text().splitlines():
        if "GREv0" not in ln:
            continue
        parts = ln.split()
        try:
            ts = datetime.strptime(parts[0], "%H:%M:%S.%f")
        except (ValueError, IndexError):
            continue
        dest = parts[4].rstrip(":")
        samples.append((ts, dest))
    counts = {}
    if not samples:
        return counts
    t1 = samples[0][0] + timedelta(seconds=window_s)
    for ts, dest in samples:
        if ts >= t1:
            break
        counts[dest] = counts.get(dest, 0) + 1
    return counts


def gre_pps_ok(n):
    return GRE_PPS - GRE_PPS_SLOP <= n <= GRE_PPS + GRE_PPS_SLOP


section("Disable offloads and wait for underlay addresses")

step("u0", "sysctl -w net.ipv4.ip_forward=1")
step("u0", "sysctl -w net.ipv4.conf.all.rp_filter=0")
step("u0", "sysctl -w net.ipv4.conf.default.rp_filter=0")
step("u0", "sysctl -w net.ipv4.conf.all.send_redirects=0")

for name, cfg in ROUTERS.items():
    step(name, "ethtool -K eth0 rx off tx off || true")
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
    ("eth4", "10.0.4.1"),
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

section("Underlay multicast relay on u0 (r0/r1/r2 only)")

# PIM stand-in for the mcast-capable LANs only. eth3/eth4 (r3/r4) are
# left out so those routers never see UNDERLAY_MCAST.
step(
    "u0",
    "nrlsmf debug 4 "
    "instance smf-u0-underlay "
    f"rmerge {U0_MCAST_IFACES} "
    "&> nrlsmf-u0-underlay.log &",
)
wait_step(
    "u0",
    'pgrep -af "nrlsmf.*instance smf-u0-underlay"',
    match="smf-u0-underlay",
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

section("Create wildcard-remote mGRE tunnels (remote 0.0.0.0)")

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

for name in MCAST_ROUTERS:
    step(name, f"ip route replace {UNDERLAY_MCAST}/32 dev eth0")

section("Overlay unicast across mGRE (before overlay nrlsmf)")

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

section("Start overlay nrlsmf (mixed inject dests)")

for name, cfg in ROUTERS.items():
    if name in MCAST_ROUTERS:
        maps = (
            f"map {GRE_DEV},{cfg['underlay']},{UNDERLAY_MCAST} "
            + " ".join(
                f"map {GRE_DEV},{cfg['underlay']},{ROUTERS[peer]['underlay']}"
                for peer in UCAST_ONLY
            )
        )
        ujoin = f"ujoin {UNDERLAY_MCAST},eth0 "
    else:
        maps = " ".join(
            f"map {GRE_DEV},{cfg['underlay']},{ocfg['underlay']}"
            for other, ocfg in ROUTERS.items()
            if other != name
        )
        ujoin = ""
    step(
        name,
        "nrlsmf debug 4 "
        f"instance smf-{name}-mixed "
        f"add overlay,cf,eth1,{GRE_DEV} "
        f"layered {GRE_DEV} "
        f"{ujoin}"
        f"{maps} "
        "&> nrlsmf-mgre-mixed.log &",
    )
    wait_step(
        name,
        f'pgrep -af "nrlsmf.*instance smf-{name}-mixed"',
        match=f"smf-{name}-mixed",
        desc=f"{name} nrlsmf running on {GRE_DEV}",
        timeout=20,
    )
    wait_step(
        name,
        'grep "regular group" nrlsmf-mgre-mixed.log',
        match="overlay",
        desc=f"{name} nrlsmf log shows overlay group",
        timeout=20,
    )

section("nrlsmf --cli show tunnel / neighbors / config (json, mixed inject dests)")

# r0/r1/r2 map underlay mcast + unicast-only remotes; r3/r4 map every other
# router as unicast. Overlay pings populate Neighbor IP from kernel neigh.
for name, cfg in ROUTERS.items():
    inst = f"smf-{name}-mixed"
    check_common_show(name, inst, group_name="overlay", ifaces=("eth1", GRE_DEV))
    if name in MCAST_ROUTERS:
        remotes = [UNDERLAY_MCAST] + [ROUTERS[p]["underlay"] for p in UCAST_ONLY]
    else:
        remotes = [ocfg["underlay"] for other, ocfg in ROUTERS.items() if other != name]
    check_show_tunnel(
        name, inst, GRE_DEV,
        local=cfg["underlay"],
        remotes=remotes,
        overlay_ip=cfg["overlay"],
        want_c=True,
    )
    check_show_neighbors(
        name, inst, GRE_DEV,
        remotes=remotes,
        neighbor_ips=[ocfg["overlay"] for other, ocfg in ROUTERS.items() if other != name],
        min_count=len(remotes),
        want_c=True,
    )
    # Wildcard remote: a group map plus unicast maps is "mixed"; unicast
    # maps only is "static". Only r0/r1/r2 ujoin the group.
    check_show_tunnel_config(
        name, inst, GRE_DEV,
        "mixed" if name in MCAST_ROUTERS else "static",
        inject=remotes,
        groups={UNDERLAY_MCAST: "eth0"} if name in MCAST_ROUTERS else {},
    )

section("[Mixed] Overlay multicast: h0 -> SMF -> h1/h2/h3/h4")

RECEIVERS = RECV_HOSTS
start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)

# 8 overlay pps x 3 mapped remotes = 24 GRE/s on r0 eth0. Capture a
# few seconds into r0's rundir, then count dests in a 1s timestamp
# window (not the first N packets).
step(
    "r0",
    "timeout 3 tcpdump -lnni eth0 "
    f"'proto gre and src host {ROUTERS['r0']['underlay']}' "
    f"&> {GRE_DUMP} || true",
)
counts = gre_dest_counts(get_target("r0").rundir / GRE_DUMP)
n_mcast = counts.get(UNDERLAY_MCAST, 0)
n_r3 = counts.get(ROUTERS["r3"]["underlay"], 0)
n_r4 = counts.get(ROUTERS["r4"]["underlay"], 0)
n_r1 = counts.get(ROUTERS["r1"]["underlay"], 0)
n_r2 = counts.get(ROUTERS["r2"]["underlay"], 0)
test_step(
    gre_pps_ok(n_mcast)
    and gre_pps_ok(n_r3)
    and gre_pps_ok(n_r4)
    and n_r1 == 0
    and n_r2 == 0,
    f"r0 eth0 1s GRE: mcast={n_mcast} r3={n_r3} r4={n_r4} "
    f"r1={n_r1} r2={n_r2} (expect {GRE_PPS}±{GRE_PPS_SLOP} each)",
    "r0",
)

wait_overlay_mcast_receivers(wait_step, RECEIVERS)

section("[Mixed] Every host sends and receives the same group")

check_all_host_mcast(
    step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "mixed underlay",
)
start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)

KEEP_RECV_MCAST = ("h1",)
IDLE_RECV_MCAST = ("h2", "h3", "h4")
KEEP_RECV_UCAST = ("h3",)
IDLE_RECV_UCAST = ("h1", "h2", "h4")
EM_WINDOW_S = 2.0
EM_IDLE_MAX_PPS = 1


section("[Mixed] Host IGMP on eth1; h0 joins 239.0.0.1")

# h0 is the sender; join 239.0.0.1 the same way h1..h4 do so r0
# eth1 is an IGMP host LAN and with-frr sees a local member.
start_overlay_mcast_servers(step, (SOURCE_HOST,), OVERLAY_MCAST)
enable_host_igmp(step, wait_step, ROUTERS)
for name in ROUTERS:
    wait_igmp_group(wait_step, name, OVERLAY_MCAST)

section("[Mixed] Runtime with-frr + elastic overlay")

# Same running CF processes. Maps, layered gre1, and overlay grouping
# stay. with-frr starts FRR IGMP polling; elastic overlay turns on EM.
for name in ROUTERS:
    inst = f"smf-{name}-mixed"
    cli_cmd(name, "with-frr", inst)
    cli_cmd(name, "elastic overlay", inst)
    check_group_elastic(
        name, inst, "overlay", enabled=True,
        ifaces=(ROUTER_HOST_IFACE, GRE_DEV),
    )

section("[Mixed] Sender only: outbound stays Limit")

# Drop receiver joins. h0's client keeps sending, so the flow stays
# in the table and every outbound iface is L.
for name in list(RECEIVERS) + [SOURCE_HOST]:
    step(name, "pkill -f '[i]perf -u -T 4 -i 1 -s' || true")
wait_oif_status(
    "r0", "smf-r0-mixed", OVERLAY_MCAST, GRE_DEV, "LIMIT",
    src=SOURCE_HOST_ADDR, timeout=40,
)

section("[Mixed] Receivers move outbound to Forward")

start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_overlay_mcast_servers(step, (SOURCE_HOST,), OVERLAY_MCAST)
wait_oif_status(
    "r0", "smf-r0-mixed", OVERLAY_MCAST, GRE_DEV, "FORWARD",
    src=SOURCE_HOST_ADDR, timeout=40,
)
wait_oif_status(
    "r1", "smf-r1-mixed", OVERLAY_MCAST, ROUTER_HOST_IFACE, "FORWARD",
    src=SOURCE_HOST_ADDR, timeout=40,
)

section("[Mixed] EM ack/forwarding state")

# r1 has a local IGMP member (h1): it must ACK upstream so r0 FORWARDs
# on gre1. The flow default is usually LIMIT; oif FwdStatus is the
# per-iface token-bucket status after EM_ACK (show groups details).
wait_em_flow("r1", "smf-r1-mixed", OVERLAY_MCAST, ack="yes", status="ACTIVE", timeout=20)
wait_em_flow("r0", "smf-r0-mixed", OVERLAY_MCAST, ack="yes", timeout=20)
wait_em_managed("r1", "smf-r1-mixed", ROUTER_HOST_IFACE, OVERLAY_MCAST, timeout=20)

section("[Mixed] Overlay mcast after elastic")

# New h1 iperf log so grep cannot match CF-era lines.
restart_overlay_mcast_servers(step, KEEP_RECV_MCAST, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, KEEP_RECV_MCAST)

section("[Mixed] Stop h2/h3/h4; keep multicast neighbor h1")

for name in IDLE_RECV_MCAST:
    step(name, "pkill iperf || true")

time.sleep(6)
wait_step(
    "h1",
    "tail -n1 iperf-h1-server.log",
    match="8 pps",
    desc="h1 still receiving application multicast at 8 pps after elastic",
    timeout=30,
)

for name in IDLE_RECV_MCAST:
    n = count_overlay_mcast_pkts(step, name, OVERLAY_MCAST, window_s=EM_WINDOW_S)
    pps = n / EM_WINDOW_S
    test_step(
        pps <= EM_IDLE_MAX_PPS,
        f"{name} non-receiver overlay mcast {pps:.1f} pps (at most {EM_IDLE_MAX_PPS})",
        target=name,
    )

section("[Mixed] Unicast neighbor h3 joins; rate-limit mcast peers and r4")

# r3 is a unicast inject dest. After h1 leaves, only r3 should ACK so
# r0 FORWARDs the r3 map and LIMITs underlay 239.1.1.1 and the r4 map.
for name in IDLE_RECV_UCAST:
    step(name, "pkill iperf || true")
restart_overlay_mcast_servers(step, KEEP_RECV_UCAST, OVERLAY_MCAST)
wait_igmp_group(wait_step, "r3", OVERLAY_MCAST)
wait_em_flow(
    "r3", "smf-r3-mixed", OVERLAY_MCAST, ack="yes", status="ACTIVE", timeout=20,
)
wait_em_flow("r0", "smf-r0-mixed", OVERLAY_MCAST, ack="yes", timeout=20)
wait_em_managed("r3", "smf-r3-mixed", ROUTER_HOST_IFACE, OVERLAY_MCAST, timeout=20)

restart_overlay_mcast_servers(step, KEEP_RECV_UCAST, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, KEEP_RECV_UCAST)

time.sleep(6)
wait_step(
    "h3",
    "tail -n1 iperf-h3-server.log",
    match="8 pps",
    desc="h3 receiving application multicast at 8 pps (unicast-only last hop)",
    timeout=30,
)

for name in IDLE_RECV_UCAST:
    n = count_overlay_mcast_pkts(step, name, OVERLAY_MCAST, window_s=EM_WINDOW_S)
    pps = n / EM_WINDOW_S
    test_step(
        pps <= EM_IDLE_MAX_PPS,
        f"{name} non-receiver overlay mcast {pps:.1f} pps (at most {EM_IDLE_MAX_PPS})",
        target=name,
    )

section("Cleanup")

cleanup_iperf(step, RECEIVERS)
step("r0", "pkill tcpdump || true")
for name in ROUTERS:
    step(name, "pkill nrlsmf || true")
    wait_step(
        name,
        "pgrep -af nrlsmf || true",
        match="",
        desc=f"{name} nrlsmf stopped",
        timeout=15,
    )

step("u0", "pkill nrlsmf || true")
test_step(True, "mGRE mixed unicast/mcast five-router mutest completed")
