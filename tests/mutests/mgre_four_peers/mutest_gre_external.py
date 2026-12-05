"""Example: "external" (metadata) GRE + nrlsmf CF among four routers.

Topology (shared with other tests in this directory):

         h0 -- r0 -- lan0 --\\
              r1 -- lan1 ---\\
                             u0   (underlay: routes ordinary IP between the LANs)
              r2 -- lan2 ---/
              r3 -- lan3 --/

What "external" (metadata) GRE means here
--------------------------------------------
Every other GRE/mGRE mode in this directory fixes its encapsulation
parameters (local address, and either a fixed remote or a wildcard
remote) directly *on the tunnel interface* -- that's what lets nrlsmf
read them straight back out via netlink with no configuration of its
own. An "external" (a.k.a. "collect metadata" or "lightweight") GRE
device has none of that: `ip link add ... type gre external` creates
an interface with no fixed local/remote/key at all. Instead, whatever
adds routes or flow rules for it supplies the encapsulation parameters
per destination, using Linux's lightweight tunnel ("lwtunnel") route
encap:

    ip route add <dst>/32 encap ip id <key> src <local> dst <remote> \\
        ttl <ttl> dev gre1

This is the mechanism SDN controllers and OVS/OVN typically use to
build many per-flow or per-peer tunnels dynamically out of a single
device, rather than the operator hand-configuring one interface per
peer. It's conceptually the multipoint-resolution equivalent of the
static NBMA table in mutest_mgre_static.py (mutest_mgre_static.py
resolves peers via `ip neigh` entries; this resolves them via
per-destination routes instead) -- just with the resolution table
expressed as routes rather than neighbor entries, and populated
externally rather than beingsomething nrlsmf or the kernel's GRE
driver can discover on its own.

Why this is the one case where nrlsmf's `map` command is required
---------------------------------------------------------------------
nrlsmf normally reads a GRE interface's local/remote endpoint addresses
straight from the kernel and needs no `map` command at all -- true for
every mode in this directory except this one. An external GRE device
reports no fixed local or remote address to read (they don't exist on
the interface itself), so nrlsmf has nothing to auto-discover. This
test deliberately starts nrlsmf once *without* `map` to show the
warning nrlsmf logs in that situation, then again *with* explicit
per-peer `map gre1,<local>,<peer>` entries. Overlay unicast still
uses the kernel lwtunnel routes (independent of `map`). Overlay
multicast inject onto this device has no single remote, so nrlsmf
transmits once per mapped unicast peer -- same send path as static
NBMA / NHRP. `map …,0.0.0.0` only records the wildcard; it is not a
send dest. `map …,dynamic` does not apply here (no `ip neigh` table).

What this example covers
-------------------------
* Underlay: unicast IP between all four routers, routed through u0.
* Overlay: one external GRE device (gre1) per router, sharing a single
  172.16.0.0/24 overlay subnet, with per-destination lwtunnel routes
  providing the encapsulation parameters to reach each other router --
  the "external" analogue of the NBMA table in mutest_mgre_static.py. gre1
  is used because the kernel's built-in fallback gre0 cannot be turned
  into a collect-md device (same reason mutest_mgre_mcast.py uses mgre0).
* nrlsmf classic flooding (`cf`) on each router's host LAN plus gre1:
    - First started *without* `map`, to confirm nrlsmf logs the
      documented "missing tunnel endpoint addressing... must map it"
      warning. Overlay unicast still works (kernel lwtunnel routes).
    - Then restarted with explicit `map gre1,<local>,<peer>` for every
      other router, so overlay-multicast inject has unicast remotes.
    - Iperf sourced on host h0, received at h1/h2/h3.

GRE receive with nrlsmf running
---------------------------------
On an external device nrlsmf reads GRE with a raw socket to learn each
packet's outer source. Its socket filter keeps only the packets nrlsmf
needs that for, so the kernel still runs GRO on the rest. To see that,
r0 sends UDP to a second overlay address that it routes to r1, and a tc
ingress action on r1's gre1 rewrites that destination to r1's overlay
address, fixing only the IP header checksum. The packet is delivered
only if GRO verified its UDP checksum before tc changed the
destination. This is checked before nrlsmf starts and while it runs.

See mutest_gre_p2p.py (point-to-point), mutest_mgre_static.py (static
NBMA mGRE), mutest_mgre_nhrp.py (NHRP-resolved mGRE), and
mutest_mgre_mcast.py (multicast-underlay mGRE) for the other GRE
tunnel modes.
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
from four_peer_hosts import cleanup_iperf
from four_peer_hosts import setup_host_lan
from four_peer_hosts import start_host_mcast_client
from four_peer_hosts import start_overlay_mcast_servers
from four_peer_hosts import wait_overlay_mcast_receivers
from kernel_compat import min_kernel_version
from smf_cli import check_common_show
from smf_cli import check_show_neighbors
from smf_cli import check_show_tunnel
from smf_cli import check_show_tunnel_config
from smf_cli import show_json

ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4"},
}

# Dedicated name: kernel fallback gre0 is not a collect-md device and
# will steal inbound GRE (and the overlay subnet) if we try to reuse it.
GRE_DEV = "gre1"
GRE_KEY = "100"
UDP_SCRIPT = script_dir() / "udp_count.py"
# Not 5555: nrlsmf treats that port as elastic control.
TEST_PORT = 6000
GRO_PROBE_SENT = 10
# A second overlay address that r0 routes to r1. r1 rewrites it to its
# own overlay address after GRO.
GRO_PROBE_DST = "172.16.0.102"
MISSING_ENDPOINT_WARNING = "missing tunnel endpoint addressing"
OVERLAY_MCAST = "239.0.0.1"

if min_kernel_version((5, 0)):
    return "skip"


def check_gre_rx_gro(label):
    """r0 sends UDP to GRO_PROBE_DST; r1 rewrites it after GRO and must get it."""
    r0 = ROUTERS["r0"]
    r1 = ROUTERS["r1"]
    step(
        "r0",
        f"ip route replace {GRO_PROBE_DST}/32 encap ip id {GRE_KEY} "
        f"src {r0['underlay']} dst {r1['underlay']} ttl 64 dev {GRE_DEV}",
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
    step("r0", f"ip route del {GRO_PROBE_DST}/32 dev {GRE_DEV}")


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

section("Create external (metadata) GRE devices with per-destination routes")

for name, cfg in ROUTERS.items():
    # Don't reuse kernel fallback gre0 as the external device: that
    # `ip link add` often fails (device exists), step() keeps going,
    # and overlay pings then hit a remote-any tunnel with no remotes.
    step(name, "ip addr flush dev gre0 2>/dev/null || true")
    step(name, "ip link set gre0 down 2>/dev/null || true")
    step(name, f"ip link del {GRE_DEV} 2>/dev/null || true")
    # No local/remote/key here at all -- that's what makes this
    # "external": the device carries none of its own encapsulation
    # parameters.
    step(name, f"ip link add name {GRE_DEV} type gre external")
    step(name, f"ip link set {GRE_DEV} multicast on")
    step(name, f"ip link set {GRE_DEV} up")
    step(name, f"ip addr add {cfg['overlay']}/24 dev {GRE_DEV}")
    # Per-destination lwtunnel routes supply the encapsulation
    # parameters that would otherwise live on the interface. This is
    # the "external" analogue of the ip-neigh NBMA table in
    # mutest_mgre_static.py -- same job, different mechanism.
    for other, ocfg in ROUTERS.items():
        if other == name:
            continue
        step(
            name,
            f"ip route replace {ocfg['overlay']}/32 encap ip id {GRE_KEY} "
            f"src {cfg['underlay']} dst {ocfg['underlay']} ttl 64 "
            f"dev {GRE_DEV}",
        )
    wait_step(
        name,
        f"ip -br link show {GRE_DEV}",
        match="UP",
        desc=f"{name} {GRE_DEV} is UP",
    )
    wait_step(
        name,
        f"ip -d link show {GRE_DEV}",
        match="external",
        desc=f"{name} {GRE_DEV} is collect-md / external",
    )
    # Confirm one lwtunnel route actually installed (not a plain
    # on-link /24 leftover from a failed encap command).
    peer = next(n for n in ROUTERS if n != name)
    wait_step(
        name,
        f"ip route get {ROUTERS[peer]['overlay']}",
        match="encap",
        desc=f"{name} overlay route to {peer} uses lwtunnel encap",
    )

section("Overlay unicast across external GRE (kernel-level, before nrlsmf)")

# This works purely from the lwtunnel routes above -- nothing here
# depends on nrlsmf or its map state, which is the point being made in
# the next section.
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

section("Start nrlsmf WITHOUT map -- confirm the documented warning fires")

for name in ROUTERS:
    step(
        name,
        "nrlsmf debug 4 "
        f"instance smf-{name}-ext-nomap "
        f"add overlay,cf,eth1,{GRE_DEV} "
        f"layered {GRE_DEV} "
        "&> nrlsmf-ext-nomap.log &",
    )
    wait_step(
        name,
        f'pgrep -af "nrlsmf.*instance smf-{name}-ext-nomap"',
        match=f"smf-{name}-ext-nomap",
        desc=f"{name} nrlsmf running on {GRE_DEV} (no map)",
        timeout=20,
    )
    wait_step(
        name,
        "grep "
        f'"{MISSING_ENDPOINT_WARNING}" nrlsmf-ext-nomap.log',
        match=GRE_DEV,
        desc=f"{name} nrlsmf logs the missing-endpoint warning for {GRE_DEV}",
        timeout=20,
    )

section("Overlay unicast still works without map (kernel handles it, not nrlsmf)")

wait_step(
    "r0",
    f"ping -c1 -W3 -I {ROUTERS['r0']['overlay']} {ROUTERS['r1']['overlay']}",
    match="1 received",
    desc="r0 ping overlay r1 (still fine -- map affects nrlsmf bookkeeping only)",
    timeout=20,
)

section("nrlsmf --cli show tunnel (json, no map -- no configured remotes)")

nomap = show_json("r0", "show tunnel", "smf-r0-ext-nomap")
if nomap is not None:
    test_step(isinstance(nomap, list), "r0 nomap show tunnel json is a list", target="r0")
    gre_rows = [r for r in nomap if isinstance(r, dict) and r.get("Interface") == GRE_DEV]
    test_step(
        not any("C" in (r.get("Flags") or "") for r in gre_rows),
        "r0 nomap show tunnel has no C flag on gre1",
        target="r0",
    )

section("Stop the un-mapped instances")

for name in ROUTERS:
    step(name, "pkill nrlsmf || true")
    wait_step(
        name,
        "pgrep -af nrlsmf || true",
        match="",
        desc=f"{name} nrlsmf stopped",
        timeout=15,
    )

section("Restart nrlsmf WITH per-peer map -- overlay mcast inject dests")

for name, cfg in ROUTERS.items():
    maps = " ".join(
        f"map {GRE_DEV},{cfg['underlay']},{ocfg['underlay']}"
        for other, ocfg in ROUTERS.items()
        if other != name
    )
    step(
        name,
        "nrlsmf debug 4 "
        f"instance smf-{name}-ext "
        f"add overlay,cf,eth1,{GRE_DEV} "
        f"layered {GRE_DEV} "
        f"{maps} "
        "&> nrlsmf-ext.log &",
    )
    wait_step(
        name,
        f'pgrep -af "nrlsmf.*instance smf-{name}-ext"',
        match=f"smf-{name}-ext",
        desc=f"{name} nrlsmf running on {GRE_DEV} (mapped)",
        timeout=20,
    )
    wait_step(
        name,
        'grep "regular group" nrlsmf-ext.log',
        match="overlay",
        desc=f"{name} nrlsmf log shows overlay group",
        timeout=20,
    )

section("nrlsmf --cli show tunnel / neighbors (json, explicit map)")

for name, cfg in ROUTERS.items():
    peers = [ocfg for other, ocfg in ROUTERS.items() if other != name]
    inst = f"smf-{name}-ext"
    check_common_show(name, inst, group_name="overlay", ifaces=("eth1", GRE_DEV))
    check_show_tunnel(
        name, inst, GRE_DEV,
        local=cfg["underlay"],
        remotes=[p["underlay"] for p in peers],
        overlay_ip=cfg["overlay"],
        want_c=True,
    )
    check_show_tunnel_config(
        name, inst, GRE_DEV, "external",
        inject=[p["underlay"] for p in peers], groups={},
    )
    # External GRE has no ip neigh table; mapped remotes appear as Neighbor IP "-".
    check_show_neighbors(
        name, inst, GRE_DEV,
        remotes=[p["underlay"] for p in peers],
        min_count=3,
        want_c=True,
    )

section("GRE receive: GRO while nrlsmf runs")

wait_step(
    "r1",
    'grep "reading outer GRE sources" nrlsmf-ext.log',
    match=GRE_DEV,
    desc=f"r1 nrlsmf reads outer GRE sources for {GRE_DEV}",
    timeout=10,
)
check_gre_rx_gro("while nrlsmf runs")

section("[External] Overlay multicast: h0 -> SMF -> h1/h2/h3")

RECEIVERS = RECV_HOSTS
start_overlay_mcast_servers(step, RECEIVERS, OVERLAY_MCAST)
start_host_mcast_client(step, wait_step, OVERLAY_MCAST)
wait_overlay_mcast_receivers(wait_step, RECEIVERS)

section("[External] Every host sends and receives the same group")

check_all_host_mcast(
    step, wait_step, host_endpoints(HOST_LANS), OVERLAY_MCAST, "external GRE",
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

test_step(True, "External (metadata) GRE four-router mutest completed")
