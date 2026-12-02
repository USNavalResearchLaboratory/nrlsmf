#!/usr/bin/env python3
"""Send or count UDP datagrams.

  udp_count.py send DST PORT COUNT
  udp_count.py recv PORT SECONDS

recv binds 0.0.0.0:PORT and prints how many datagrams it got, e.g.
"received=10".
"""

import select
import socket
import sys
import time


def send(dst, port, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(count):
        s.sendto(b"udp-count %d" % i, (dst, port))
        time.sleep(0.1)


def recv(port, seconds):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    n = 0
    end = time.time() + seconds
    while time.time() < end:
        ready, _, _ = select.select([s], [], [], 0.5)
        if ready:
            s.recv(2048)
            n += 1
    print(f"received={n}", flush=True)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "send":
        send(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
    else:
        recv(int(sys.argv[2]), float(sys.argv[3]))
