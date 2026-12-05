# GRE / mGRE four-router mutests

Four routers (r0..r3) building GRE/mGRE overlay tunnels across a shared
underlay router (u0).

```
       h0 -- r0 -- lan0 --\
       h1 -- r1 -- lan1 ---\
                            u0   (underlay: routes/relays between the LANs)
       h2 -- r2 -- lan2 ---/
       h3 -- r3 -- lan3 --/
```

`r0`..`r3` also share one more Ethernet LAN, `side` (their `eth2`). Only
`mutest_mgre_second_path.py` addresses it; the other tests leave it unused.

`h0`..`h3` are application hosts off `r0`..`r3` (iperf source/receivers; not GRE/SMF nodes).
Each SMF router CFs its host LAN (`eth1`) plus its GRE iface so nrlsmf is
both the first hop onto the overlay and the last hop off it. Overlay GRE
ifaces are `layered` so a packet received on the tunnel is not flooded
back out of it, except the NHRP hub (`r3`): nhrpd only programs
spoke→hub and hub→spokes, so the hub must replicate overlay multicast.

`u0` is the "underlay" node — it plays the role of the WAN/network that
a real GRE tunnel would cross, and that the operator running the
overlay generally does *not* control. It runs no GRE/nrlsmf overlay of
its own. In the multicast-underlay test it is the underlay multicast,
first as a dumb flooding relay (its own nrlsmf, `rmerge` across its
LANs) and then as a PIM-SM router (FRR `pimd`, u0 as the RP, IGMP on
each LAN) that only forwards the group to LANs that joined it. It is
never given an NHRP role, for the same reason: NHRP is part of the
overlay's own control plane and belongs on operator-controlled
infrastructure, not on the untrusted transit network.

`r0`..`r3` are the routers that actually build tunnels and run nrlsmf.
In the NHRP test, `r3` additionally acts as the hub / NHRP Server —
still one of the operator's own four routers, just doing double duty.

## Tests

| File | Mode | What resolves "which peer?" |
|------|------|------------------------------|
| `mutest_gre_p2p.py` | Point-to-point GRE (two independent pairs: r0<->r1, r2<->r3) | N/A — each tunnel has exactly one fixed peer |
| `mutest_gre_linklocal.py` | Point-to-point GRE, r0<->r1, `tunnel` group with elastic and then advertise | N/A — one fixed peer. Link-local multicast is forwarded at the send rate; other multicast stays under elastic flow control |
| `mutest_mgre_static.py` | Multipoint GRE, static NBMA | Kernel `ip neigh` for overlay unicast; nrlsmf `map <gre>,<local>,dynamic` learns those dests for overlay multicast inject. `dynamic` must skip multicast neighbor entries and entries mapped to the router's own underlay address, and must keep a peer while any of its overlay addresses still maps to it. GRO on `gre1` must still run while nrlsmf reads GRE. Ends with runtime `with-frr` + `elastic overlay` on the same `eth1,gre1` group (keep h1, stop h2/h3; idle hosts at most 1 pps). |
| `mutest_mgre_nhrp.py` | Multipoint GRE, NHRP-resolved | FRR `nhrpd` programs kernel `ip neigh` (hub/NHS on `r3`, never `u0`); nrlsmf `map …,dynamic` learns those dests. Spokes are layered; the hub is not (overlay-mcast replicator). |
| `mutest_mgre_mcast.py` | Multipoint GRE, multicast underlay remote | Nothing: the device remote is the group, the kernel joins it on `eth0` (no `ujoin`, no `map`), and the underlay delivers one transmission to every router. First over a flooding underlay (u0's own nrlsmf `rmerge`): checked on the wire at u0 (one copy per packet to the group, no unicast GRE), with classic flooding and with `elastic`, and by taking one router's tunnel down (its host gets nothing) and back up. Then over a PIM underlay (FRR `pimd` on u0), where u0 must stop sending the group to a router that left; that phase skips if u0 cannot route senders off the RP's link (old kernel and old pimd) |
| `mutest_mgre_elastic_ack.py` | Multipoint GRE, static NBMA, `elastic` with two relays | Each elastic acknowledgement must be encapsulated to the flow's relay (the outer GRE source of the data), never the flow source. Checked on the wire at u0 and in `show groups details`, normally, with no previous hop at all (the capture reporting the inner source, `NRLSMF_TEST_CAPTURE_INNER_SRC=1`), and with GRE protected by IPsec (ESP transport mode). The relay sends the flow at full rate only to the routers that acknowledged it and at the LIMIT rate to the others, even though gre1 is FORWARD; with no previous hop known, the routers that acknowledged still get the full rate |
| `mutest_mgre_linklocal_replicate.py` | Multipoint GRE, static NBMA, OSPF (broadcast network) on `gre1` | Kernel `ip neigh` for overlay unicast. OSPF hellos to 224.0.0.5 get the group as outer destination, which no remote-any device decapsulates, so no adjacency forms without nrlsmf or with nrlsmf alone (`linkLocalReplicate` is off by default). With `linkLocalReplicate on`, nrlsmf copies the router's own link-local multicast to each mapped peer as unicast-outer GRE; all four routers then reach Full or 2-Way and learn OSPF routes over `gre1`. ospfd runs with `no proactive-arp`: on Linux 5.16 and later its neighbor probe clears the static NBMA entries |
| `mutest_mgre_second_path.py` | Multipoint GRE, static NBMA, plus the shared `side` LAN (`eth2`) as a second path | Kernel `ip neigh`; nrlsmf `map <gre>,<local>,dynamic`. Both paths are layered and in one `elastic` group with `with-frr`, and the side LAN is an `igmpProxy` interface. With both paths up, a router that gets the side LAN copy first forwards it into `gre1` to every peer, the sender's router included; elastic keeps that copy back to about 1 pps per peer. With the side LAN down on every router nothing may come back over `gre1` and every host still gets the full rate; once it is back up, nrlsmf forwards on it again |
| `mutest_gre_external.py` | "External" (metadata) GRE | Per-destination lwtunnel routes for overlay unicast; nrlsmf overlay-multicast inject uses explicit `map <gre>,<local>,<peer>` (`dynamic` does not apply — no `ip neigh`). Skipped on Linux < 5.0. |

Each file's docstring explains its mode in detail, including how it
compares to the others and what it demonstrates about nrlsmf's `map`/
`ujoin`/`uleave` commands. Static NBMA and NHRP overlay multicast use
`map <gre>,<local>,dynamic` (learn from `ip neigh`; nhrpd fills that
table in the NHRP test, and the hub is the overlay-mcast replicator). Multicast-underlay mGRE needs neither `map` nor `ujoin`.
Every test checks `show tunnel config` for its device's mode and the
underlay destinations it sends overlay multicast to.
External/metadata GRE uses explicit unicast `map`s because the device
has no endpoints to auto-discover and no `ip neigh` table to learn.
`0.0.0.0` is the kernel wildcard remote, not a learn switch.

None of these tests put the overlay on the kernel's fallback `gre0`
(remote any / local any). That device steals inbound GRE and the
overlay subnet if it is left addressed or up. Every variant creates a
dedicated tunnel (`gre1`, or `mgre0` for the multicast-remote case)
and flushes/`down`s `gre0` first.

## Run

From `tests/mutests` (requires root, FRR with `nhrpd` and `ospfd` enabled, `nrlsmf` on PATH):

```bash
sudo mutest mgre_four_peers
# or one file:
sudo mutest mgre_four_peers/mutest_gre_p2p.py
sudo mutest mgre_four_peers/mutest_gre_linklocal.py
sudo mutest mgre_four_peers/mutest_mgre_static.py
sudo mutest mgre_four_peers/mutest_mgre_nhrp.py
sudo mutest mgre_four_peers/mutest_mgre_mcast.py
sudo mutest mgre_four_peers/mutest_gre_external.py
sudo mutest mgre_four_peers/mutest_mgre_elastic_ack.py
sudo mutest mgre_four_peers/mutest_mgre_linklocal_replicate.py
sudo mutest mgre_four_peers/mutest_mgre_second_path.py
```
