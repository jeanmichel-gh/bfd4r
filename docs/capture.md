# bfd4r-capture

BFD packets captured next to a router and dissected, one JSON line
each, for routescope's packet pane. The design is routescope's
`docs/design/bfd-capture.md`, approved 2026-12-05.

```sh
bfd4r-capture -i eth0                  # tcpdump on eth0
bfd4r-capture -r capture.pcap -c 10    # a pcap file, the first 10 packets
bfd4r-capture -r - < capture.pcap      # a pcap stream on stdin
```

| Option | What |
| --- | --- |
| `-i IFACE` | where tcpdump captures, `eth0` by default |
| `-r FILE` | a pcap file, or `-` for stdin, in place of tcpdump |
| `-f EXPR` | tcpdump's filter, BFD's ports by default, tagged too (below) |
| `-c N` | stop after N packets |

A first word `capture` is dropped, since routescope runs every capture
image as `IMAGE capture -i IFACE`.

## What it prints

```json
{"capture": {"interface": "eth0", "file": null, "link": "ethernet", "filter": "udp port 3784 or udp port 4784 or udp port 3785 or (vlan and (udp port 3784 or udp port 4784 or udp port 3785 or (vlan and (udp port 3784 or udp port 4784 or udp port 3785))))", "unit": "frame"}}
{"packet": {"seq": 1, "time": "2026-11-20T05:18:16.610887Z", "length": 66, "hex": "5afe…", "summary": "BFDv1, Control, State Up, Flags: [none], length: 24, my 0x39554fea, your 0x2a99c705", "fields": [], "errors": []}}
```

An error is one line, `{"error": "..."}`, and the exit status is 1.

- `fields` are the layers with their offsets in the frame: Ethernet
  (with VLAN tags) or Linux cooked, IPv4 or IPv6, UDP, then the BFD
  packet from `BFD::Control#to_capture` (`docs/building-objects.md`).
- `summary` is `BFD::Control#to_s`, tcpdump's line, with
  `(multihop)` after a packet to port 4784.
- `errors` are `BFD::Validation`'s findings on the packet, so the pane
  shows what bfdd4r would discard. The TTL rule of RFC 5881 5 is
  checked only for one hop, port 3784.
- An Echo packet, to port 3785, is shown as its octets: only its
  sender reads it (RFC 5880 5).

## The filter, tagged frames and `any`

The ports are RFC 5881 4 (Control 3784, Echo 3785) and RFC 5883 5
(multihop 4784).

On an interface the filter takes BFD's ports untagged, under one VLAN
tag and under QinQ's two. `udp port` alone reads the EtherType at
octet 12. So it dropped a frame whose tag is written in the frame, as a
raw socket sends it. It kept one whose tag the kernel took off, as on a
VLAN subinterface. Both were measured with tcpdump 4.99.5 and libpcap
1.10.5.

On `-i any`, tcpdump writes Linux cooked v2 (link type 276) unless
asked. The helper asks for v1 (`-y LINUX_SLL`, link type 113), which
it reads, with the tag tcpdump puts back after the cooked header. v1
refuses `vlan`, and a frame with its tag written in passed no protocol
test there, but it passed `not (ip or ip6)`. So the filter on `any` is
BFD's ports `or not (ip or ip6)`, and the helper prints only BFD,
counted by `seq`. With `-f`, it prints every frame. A packet sent on a
VLAN subinterface shows twice on `any`: untagged on the subinterface,
and tagged on its parent.

## The image

```sh
docker build -t bfd4r-capture:latest .
docker build --target test .           # the unit tier in the image
docker run --rm --network container:ROUTER --cap-add NET_RAW bfd4r-capture:latest -i eth1
```

routescope names it with `ROUTESCOPE_BFD_CAPTURE_IMAGE`, and
`tools/vm-update.sh` builds it on its VMs.
