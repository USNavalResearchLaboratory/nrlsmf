#!/usr/bin/env python3
"""Send or receive one multicast group on a host.

  mesh_mcast.py send IFACE SRC GROUP PORT PPS
  mesh_mcast.py recv IFACE SRC GROUP PORT

send does not join the group. recv joins and prints one line per
second, after a one-second warmup:

  mesh-pps=N srcs=a,b,c

srcs is every source address seen in that second, sorted. The local
copy is this host's own sends: the kernel does not deliver a second
copy when a router forwards the same packet back with this host's
source address.
"""

import select
import socket
import sys
import time


def open_sender(src):
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    out.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
    out.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
    out.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    return out


def send_forever(src, group, port, pps):
    out = open_sender(src)
    interval = 1.0 / pps
    nxt = time.monotonic()
    while True:
        out.sendto(b"mesh", (group, port))
        nxt += interval
        delay = nxt - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            nxt = time.monotonic()


def open_receiver(src, group, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((group, port))
    sock.setsockopt(
        socket.IPPROTO_IP,
        socket.IP_ADD_MEMBERSHIP,
        socket.inet_aton(group) + socket.inet_aton(src),
    )
    sock.setblocking(False)
    return sock


def take(sock, seconds):
    counts = {}
    end = time.monotonic() + seconds
    while True:
        remain = end - time.monotonic()
        if remain <= 0:
            break
        ready, _, _ = select.select([sock], [], [], remain)
        if not ready:
            continue
        _, addr = sock.recvfrom(2048)
        counts[addr[0]] = counts.get(addr[0], 0) + 1
    return counts


def recv_forever(src, group, port):
    sock = open_receiver(src, group, port)
    take(sock, 1.0)
    while True:
        counts = take(sock, 1.0)
        srcs = ",".join(sorted(counts))
        print(f"mesh-pps={sum(counts.values())} srcs={srcs}", flush=True)


def main():
    mode = sys.argv[1]
    iface, src, group, port = sys.argv[2:6]
    port = int(port)
    # iface selects the host LAN for the route the test installs; the
    # membership and send socket are bound to SRC on that LAN.
    del iface
    if mode == "send":
        send_forever(src, group, port, int(sys.argv[6]))
    elif mode == "recv":
        recv_forever(src, group, port)
    else:
        sys.stderr.write("mode must be send or recv\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
