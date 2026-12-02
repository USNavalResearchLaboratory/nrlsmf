#!/usr/bin/env python3
"""Send or receive link-local multicast on a router itself.

  local_mcast.py send IFACE GROUP PORT COUNT
  local_mcast.py recv IFACE GROUP PORT SECONDS

recv opens the two sockets a routing application usually has on one
port: a group socket bound to GROUP and joined on IFACE, and a
wildcard socket bound to 0.0.0.0. It prints how many datagrams each
one got, e.g. "group=20 wildcard=20".
"""

import select
import socket
import struct
import sys
import time


def mreqn(group, iface):
    return struct.pack(
        "4s4si",
        socket.inet_aton(group),
        socket.inet_aton("0.0.0.0"),
        socket.if_nametoindex(iface),
    )


def udp_socket(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    return s


def send(iface, group, port, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, mreqn(group, iface))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    for i in range(count):
        s.sendto(b"local-mcast %d" % i, (group, port))
        time.sleep(0.1)


def recv(iface, group, port, seconds):
    grp = udp_socket(group, port)
    grp.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreqn(group, iface))
    wild = udp_socket("0.0.0.0", port)
    counts = {grp: 0, wild: 0}
    end = time.time() + seconds
    while time.time() < end:
        ready, _, _ = select.select(list(counts), [], [], 0.5)
        for s in ready:
            s.recv(2048)
            counts[s] += 1
    print(f"group={counts[grp]} wildcard={counts[wild]}", flush=True)


if __name__ == "__main__":
    mode, iface, group, port, n = sys.argv[1:6]
    if mode == "send":
        send(iface, group, int(port), int(n))
    else:
        recv(iface, group, int(port), float(n))
