"""OSPF across one multipoint GRE mesh, with nrlsmf linkLocalReplicate.

Topology (shared with other tests in this directory):

        h0 -- r0 -- lan0 --\\
        h1 -- r1 -- lan1 ---\\
                             u0   (underlay: routes ordinary IP between the LANs)
        h2 -- r2 -- lan2 ---/
        h3 -- r3 -- lan3 --/

Why OSPF does not come up on plain mGRE
----------------------------------------
r0..r3 share one remote-any GRE device (gre1, static NBMA neighbors as
in mutest_mgre_static.py) and run OSPF on it as a broadcast network.
OSPF hellos go to 224.0.0.5. The kernel has no peer for a link-local
group on a device without a remote, so it uses the group itself as the
outer destination, and no remote-any GRE device decapsulates GRE sent
to a multicast outer destination. No router hears another, so no
adjacency forms. Overlay unicast works throughout.

What linkLocalReplicate changes
----------------------------
With `linkLocalReplicate on` (it is off by default), nrlsmf copies link-local multicast that the
router itself sends on gre1 to each mapped peer, as unicast-outer GRE.
The peers' kernels decapsulate those copies and deliver them as
received on gre1, with the group still the destination, so ospfd gets
them on its normal socket. No packet is rewritten anywhere.
`linkLocalReplicate {on|off}` sets it for every such device and
`linkLocalReplicate gre1,{on|off}` for one, at startup or at runtime.

ospfd runs with `no proactive-arp`. With it on (the default), ospfd has
zebra send RTM_NEWNEIGH with NTF_USE for each new neighbor. Since Linux
5.16 that clears NUD_PERMANENT on the existing entry, and a NOARP GRE
device cannot resolve it again, so the static NBMA neighbors go FAILED
and overlay unicast stops. Older kernels leave the entry alone.

Checks, on all four routers:
1. OSPF running, no nrlsmf: no OSPF neighbor.
2. nrlsmf started (cf, `map gre1,<local>,dynamic`) with the default
   (off): still no OSPF neighbor.
3. nrlsmf restarted with `linkLocalReplicate on`: three OSPF neighbors each, Full
   or 2-Way, and an OSPF route over gre1 to every other router's host
   LAN (that needs link state updates, which also go to 224.0.0.5/6).
4. `linkLocalReplicate gre1,off` at runtime: the neighbors go away.
5. `linkLocalReplicate gre1,on` at runtime: the neighbors come back.
"""

from munet.mutest.userapi import script_dir
from munet.mutest.userapi import section
from munet.mutest.userapi import step
from munet.mutest.userapi import test_step
from munet.mutest.userapi import wait_step

import json
import sys
import time

sys.path.insert(0, str(script_dir()))
sys.path.insert(0, str(script_dir().parent))
from smf_cli import check_show_tunnel_config
from smf_cli import expect_ok

ROUTERS = {
    "r0": {"underlay": "10.0.0.2", "overlay": "172.16.0.1", "lan": "192.168.55.0/24"},
    "r1": {"underlay": "10.0.1.2", "overlay": "172.16.0.2", "lan": "192.168.56.0/24"},
    "r2": {"underlay": "10.0.2.2", "overlay": "172.16.0.3", "lan": "192.168.57.0/24"},
    "r3": {"underlay": "10.0.3.2", "overlay": "172.16.0.4", "lan": "192.168.58.0/24"},
}
GRE_DEV = "gre1"
# Hello every second and a 4 s dead interval keep the waits short.
NO_NEIGHBOR_WAIT_S = 8


def ospf_neighbors(node):
    """{neighbor router id: state} from 'show ip ospf neighbor json'."""
    raw = step(node, "vtysh -c 'show ip ospf neighbor json'")
    try:
        data = json.loads(raw[raw.index("{"):])
    except ValueError:
        return {}
    out = {}
    for rid, rows in (data.get("neighbors") or {}).items():
        for row in rows if isinstance(rows, list) else [rows]:
            state = row.get("nbrState") or row.get("state") or ""
            out[rid] = state.split("/")[0]
    return out


def ospf_gre_routes(node):
    """Prefixes with an OSPF route over GRE_DEV."""
    raw = step(node, "vtysh -c 'show ip route ospf json'")
    try:
        data = json.loads(raw[raw.index("{"):])
    except ValueError:
        return set()
    have = set()
    for prefix, routes in data.items():
        for route in routes:
            if not route.get("selected"):
                continue
            for nh in route.get("nexthops", []):
                if nh.get("interfaceName") == GRE_DEV and nh.get("active"):
                    have.add(prefix)
    return have


def check_no_neighbors(label):
    time.sleep(NO_NEIGHBOR_WAIT_S)
    for name in ROUTERS:
        nbrs = ospf_neighbors(name)
        test_step(not nbrs, f"{name} has no OSPF neighbor {label} (got {nbrs})",
                  target=name)


section("Disable offloads and wait for underlay addresses")

step("u0", "sysctl -w net.ipv4.ip_forward=1")
for name, cfg in ROUTERS.items():
    step(name, "ethtool -K eth0 rx off tx off || true")
    wait_step(name, "ip -br addr show dev eth0", match=cfg["underlay"],
              desc=f"{name} underlay address {cfg['underlay']}", timeout=30)
for ifname in ("eth0", "eth1", "eth2", "eth3"):
    step("u0", f"ethtool -K {ifname} rx off tx off || true")

for src in ROUTERS:
    for dst, dcfg in ROUTERS.items():
        if src != dst:
            wait_step(src, f"ping -c1 -W2 {dcfg['underlay']}", match="1 received",
                      desc=f"{src} ping underlay {dst} ({dcfg['underlay']})",
                      timeout=20)

section("Create multipoint GRE tunnels with static NBMA neighbors")

for name, cfg in ROUTERS.items():
    step(name, "ip addr flush dev gre0 2>/dev/null || true")
    step(name, "ip link set gre0 down 2>/dev/null || true")
    step(name, f"ip link del {GRE_DEV} 2>/dev/null || true")
    step(name, f"ip link add name {GRE_DEV} type gre "
               f"local {cfg['underlay']} remote 0.0.0.0 ttl 64")
    step(name, f"ip addr add {cfg['overlay']}/24 dev {GRE_DEV}")
    step(name, f"ip link set {GRE_DEV} multicast on")
    step(name, f"ip link set {GRE_DEV} up")
    for other, ocfg in ROUTERS.items():
        if other != name:
            step(name, f"ip neigh replace {ocfg['overlay']} lladdr {ocfg['underlay']} "
                       f"nud permanent dev {GRE_DEV}")

for src, scfg in ROUTERS.items():
    for dst, dcfg in ROUTERS.items():
        if src != dst:
            wait_step(src, f"ping -c1 -W3 -I {scfg['overlay']} {dcfg['overlay']}",
                      match="1 received",
                      desc=f"{src} ping overlay {dst} ({dcfg['overlay']})",
                      timeout=20)

section("OSPF on mGRE without nrlsmf")

for name, cfg in ROUTERS.items():
    step(name, "pkill -x ospfd || true")
    # Current FRR only redirects a daemon's stdio to /dev/null when it is a
    # tty. mutest captures the command on a pipe, so without this the child
    # keeps the pipe open and the step never returns.
    step(name, "/usr/lib/frr/ospfd -d -A 127.0.0.1 </dev/null >/dev/null 2>&1")
    wait_step(name, "pgrep -x ospfd", match=r"\d+", desc=f"{name} ospfd running",
              timeout=20)
    step(
        name,
        "vtysh -c 'configure terminal' "
        f"-c 'interface {GRE_DEV}' -c 'ip ospf network broadcast' "
        "-c 'ip ospf hello-interval 1' -c 'ip ospf dead-interval 4' -c 'exit' "
        f"-c 'router ospf' -c 'ospf router-id {cfg['overlay']}' "
        "-c 'no proactive-arp' "
        "-c 'passive-interface eth1' "
        "-c 'network 172.16.0.0/24 area 0' "
        f"-c 'network {cfg['lan']} area 0'",
    )

check_no_neighbors("without nrlsmf")

def start_nrlsmf(extra):
    for name, cfg in ROUTERS.items():
        step(name, "pkill nrlsmf || true")
        wait_step(name, "pgrep -x nrlsmf || true", match="",
                  desc=f"{name} previous nrlsmf stopped", timeout=15)
        step(
            name,
            "nrlsmf debug 4 "
            f"instance smf-{name} "
            f"{extra}"
            f"add overlay,cf,eth1,{GRE_DEV} "
            f"layered {GRE_DEV} "
            f"map {GRE_DEV},{cfg['underlay']},dynamic "
            "&> nrlsmf-linklocal-replicate.log &",
        )
        wait_step(name, 'grep "regular group" nrlsmf-linklocal-replicate.log', match="overlay",
                  desc=f"{name} nrlsmf running on {GRE_DEV}", timeout=20)
        check_show_tunnel_config(name, f"smf-{name}", GRE_DEV, "dynamic", groups={})


def check_neighbors_up(label):
    for name in ROUTERS:
        want = {ocfg["overlay"] for other, ocfg in ROUTERS.items() if other != name}
        deadline = time.time() + 60
        nbrs = {}
        while time.time() < deadline:
            nbrs = ospf_neighbors(name)
            if (set(nbrs) == want and
                    all(s in ("Full", "2-Way") for s in nbrs.values()) and
                    "Full" in nbrs.values()):
                break
            time.sleep(2)
        test_step(set(nbrs) == want and all(s in ("Full", "2-Way") for s in nbrs.values())
                  and "Full" in nbrs.values(),
                  f"{name} OSPF neighbors {sorted(want)} Full or 2-Way {label} (got {nbrs})",
                  target=name)


section("OSPF on mGRE with nrlsmf and the default linkLocalReplicate (off)")

start_nrlsmf("")
check_no_neighbors("with nrlsmf and the default")

section("OSPF on mGRE with nrlsmf and linkLocalReplicate on")

start_nrlsmf("linkLocalReplicate on ")
check_neighbors_up("with linkLocalReplicate on")

for name in ROUTERS:
    want = {ocfg["lan"] for other, ocfg in ROUTERS.items() if other != name}
    deadline = time.time() + 60
    have = set()
    while time.time() < deadline:
        have = ospf_gre_routes(name)
        if want <= have:
            break
        time.sleep(2)
    test_step(want <= have,
              f"{name} OSPF routes over {GRE_DEV} to {sorted(want)} (got {sorted(have)})",
              target=name)

section("linkLocalReplicate off and on again for one device at runtime")

for name in ROUTERS:
    expect_ok(name, f"linkLocalReplicate {GRE_DEV},off", f"smf-{name}")
check_no_neighbors(f"after linkLocalReplicate {GRE_DEV},off")

for name in ROUTERS:
    expect_ok(name, f"linkLocalReplicate {GRE_DEV},on", f"smf-{name}")
check_neighbors_up(f"after linkLocalReplicate {GRE_DEV},on")

section("Cleanup")

for name in ROUTERS:
    step(name, "pkill nrlsmf || true")
    step(name, "pkill -x ospfd || true")
    wait_step(name, "pgrep -af 'nrlsmf|ospfd' || true", match="",
              desc=f"{name} nrlsmf and ospfd stopped", timeout=15)

test_step(True, "OSPF on mGRE with linkLocalReplicate mutest completed")
