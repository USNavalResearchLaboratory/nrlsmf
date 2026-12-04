"""Elastic Multicast takes joins from IGMPv3 reports sent out a device.

Topology (shared with other tests in this directory):

  h0 -- lan0 --\\
                 r0
  h1 -- lan1 --/

What this example covers
-------------------------
* nrlsmf on r0 with a `device vif0,eth1` virtual interface (it takes
  over eth1's addresses) and `add net,cf,eth0,vif0 elastic net`.
* An IGMP report that the local stack sends out a device passes
  through nrlsmf, which takes each join in it as a local membership.
* An IGMPv3 report can carry several group records. A link-local
  record (224.0.0.x) is skipped, and the records after it in the same
  report must still be read. The report is built by hand so that the
  link-local record comes first.

The reports join groups that r0's own stack never joined, so the only
way they can show up in "show groups memberships" is through the
report.
"""

import json
import shlex
import time

from munet.mutest.userapi import script_dir
from munet.mutest.userapi import section
from munet.mutest.userapi import step
from munet.mutest.userapi import test_step
from munet.mutest.userapi import wait_step

import sys

sys.path.insert(0, str(script_dir()))
sys.path.insert(0, str(script_dir().parent))
from smf_cli import cli_cmd
from smf_cli import parse_json_blob

NODE = "r0"
INST = "smf-device-igmp"
VIF = "vif0"
PLAIN_GROUP = "239.2.2.3"
LINKLOCAL_GROUP = "224.0.0.251"
AFTER_LINKLOCAL_GROUP = "239.2.2.2"

# Sends one IGMPv3 report out an interface: argv is the interface, then
# one group per record, each a CHANGE_TO_EXCLUDE_MODE record with no
# sources (an any-source join).
SEND_REPORT = "; ".join((
    "import socket, struct, sys",
    "dev, groups = sys.argv[1], sys.argv[2:]",
    "recs = b''.join(struct.pack('!BBH4s', 4, 0, 0, socket.inet_aton(g)) for g in groups)",
    "msg = struct.pack('!BBHHH', 0x22, 0, 0, 0, len(groups)) + recs",
    "s = sum(struct.unpack('!%dH' % (len(msg) // 2), msg))",
    "s = (s >> 16) + (s & 0xffff)",
    "s += s >> 16",
    "msg = msg[:2] + struct.pack('!H', ~s & 0xffff) + msg[4:]",
    "sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)",
    "sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())",
    "sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, "
    "struct.pack('4s4si', bytes(4), bytes(4), socket.if_nametoindex(dev)))",
    "sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)",
    "sock.sendto(msg, ('224.0.0.22', 0))",
    "print('sent', len(groups), 'records')",
))


def send_report(groups):
    args = " ".join(groups)
    out = step(NODE, f"python3 -c {shlex.quote(SEND_REPORT)} {VIF} {args}")
    test_step(
        f"sent {len(groups)} records" in (out or ""),
        f"{NODE} sent an IGMPv3 report out {VIF} with records {args}",
        target=NODE,
    )


def managed_groups():
    try:
        rows = parse_json_blob(cli_cmd(NODE, "show groups memberships json", INST))
    except (json.JSONDecodeError, ValueError):
        return set()
    return {
        row.get("MCastAddr")
        for row in rows or ()
        if isinstance(row, dict) and row.get("Interface") == VIF
        and "MANAGED" in (row.get("Flags") or [])
    }


def wait_managed(group, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if group in managed_groups():
            break
        time.sleep(1)
    found = group in managed_groups()
    test_step(found, f"{NODE} has a managed membership for {group} on {VIF}", target=NODE)
    return found


section("Verify interfaces are ready")

for node in ("h0", "h1", "r0"):
    step(node, "ethtool -K eth0 rx off tx off")
step("r0", "ethtool -K eth1 rx off tx off")

wait_step(
    NODE,
    "ip -br addr show dev eth1",
    match="10.0.1.1/24",
    desc="r0 eth1 has address 10.0.1.1/24",
)

section("Start nrlsmf with an elastic group over a device")

step(
    NODE,
    f"nrlsmf debug 4 instance {INST} device {VIF},eth1 "
    f"add net,cf,eth0,{VIF} elastic net &> nrlsmf-device-igmp.log &",
)
wait_step(
    NODE,
    'pgrep -f "[n]rlsmf.*elastic net" >/dev/null && echo running || echo stopped',
    match="running",
    desc="nrlsmf is started with elastic group net",
)
wait_step(
    NODE,
    f"ip -br link show dev {VIF} 2>/dev/null",
    match=VIF,
    desc=f"nrlsmf created {VIF}",
    timeout=20,
)
# protolib sets the device's address and brings it up with
# /sbin/ifconfig. Where net-tools is not installed that does nothing,
# so do it here; the reports only need the device up.
step(
    NODE,
    f"ip -br addr show dev {VIF} | grep -q 10.0.1.1/24 || "
    f"{{ ip link set {VIF} up; ip addr replace 10.0.1.1/24 dev {VIF}; }}",
)
wait_step(
    NODE,
    f"ip -br addr show dev {VIF}",
    match="10.0.1.1/24",
    desc=f"{VIF} is up with 10.0.1.1/24",
    timeout=20,
)
before = managed_groups()
test_step(
    PLAIN_GROUP not in before and AFTER_LINKLOCAL_GROUP not in before,
    f"{NODE} has no membership for the test groups before any report",
    target=NODE,
)

section("A report with one join")

send_report([PLAIN_GROUP])
wait_managed(PLAIN_GROUP)

section("A report whose first record is link-local")

send_report([LINKLOCAL_GROUP, AFTER_LINKLOCAL_GROUP])
wait_managed(AFTER_LINKLOCAL_GROUP)
test_step(
    LINKLOCAL_GROUP not in managed_groups(),
    f"{NODE} took no membership for link-local {LINKLOCAL_GROUP}",
    target=NODE,
)

section("Cleanup")

step(NODE, f'pkill -f "[n]rlsmf.*instance {INST}" || true')
wait_step(
    NODE,
    'pgrep -x nrlsmf >/dev/null && echo running || echo stopped',
    match="stopped",
    desc="r0 nrlsmf stopped",
)
wait_step(
    NODE,
    "ip -br addr show dev eth1",
    match="10.0.1.1/24",
    desc="eth1 has its address back",
    timeout=20,
)

test_step(True, "nrlsmf device IGMP mutest completed")
