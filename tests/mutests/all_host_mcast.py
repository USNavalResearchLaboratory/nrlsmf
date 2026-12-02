"""Every attached host sends and receives one multicast group.

Each host sends SEND_PPS datagrams per second. Each host must receive
that rate from every host in the set, including itself, so four hosts
show up as 16 pps.
"""

from pathlib import Path

SEND_PPS = 4
PORT = 5002
SCRIPT = Path(__file__).resolve().parent / "mesh_mcast.py"


def host_endpoints(host_lans):
    """(host, address) pairs from a HOST_LANS table."""
    return tuple((host, addr) for _router, _raddr, host, addr in host_lans)


def _stop_mesh(step, hosts):
    for name, _addr in hosts:
        step(name, "pkill iperf || true")
        step(name, "pkill -f '[m]esh_mcast.py' || true")


def _start_mesh(step, hosts, mcast, mode, iface):
    extra = f" {SEND_PPS}" if mode == "send" else ""
    for name, addr in hosts:
        step(name, f"ip route replace {mcast}/32 dev {iface}")
        step(
            name,
            f"python3 {SCRIPT} {mode} {iface} {addr} {mcast} {PORT}{extra} "
            f"> mesh-mcast-{mode}-{name}.log 2>&1 &",
        )


def check_all_host_mcast(step, wait_step, hosts, mcast, label, iface="eth0"):
    """hosts is a sequence of (name, address) on one flooding domain.

    Senders start first and do not join. Receivers start after that.
    Limit and Forward are elastic flow states; classic flooding does
    not report them. See ``show groups details`` once elastic is on.
    """
    want = SEND_PPS * len(hosts)
    srcs = ",".join(sorted(addr for _name, addr in hosts))
    srcs_re = srcs.replace(".", r"\.")
    band = "|".join(str(want + delta) for delta in (-1, 0, 1))
    _stop_mesh(step, hosts)
    step(hosts[0][0], "sleep 0.5")
    _start_mesh(step, hosts, mcast, "send", iface)
    _start_mesh(step, hosts, mcast, "recv", iface)
    for name, _addr in hosts:
        wait_step(
            name,
            f"grep -E 'mesh-pps=({band}) srcs={srcs_re}' mesh-mcast-recv-{name}.log",
            match=f"srcs={srcs}",
            exact_match=True,
            desc=(
                f"{name} receives {mcast} from every host at "
                f"{want} pps ({label})"
            ),
            timeout=25,
        )
    _stop_mesh(step, hosts)
