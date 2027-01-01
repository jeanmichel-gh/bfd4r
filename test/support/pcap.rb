#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of BFD4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# The BFD packets of a capture: each UDP payload to port 3784 in a pcap
# of Ethernet, IPv4 and UDP, as tcpdump -w writes on Linux, with its
# source and TTL. Only what the fixtures need: no VLAN, no IPv6.
module Pcap
  Packet = Struct.new(:source, :ttl, :payload)

  module_function

  # The capture time of each BFD packet, in seconds.
  def bfd_times(path)
    each_bfd(path).map(&:first)
  end

  def bfd(path)
    each_bfd(path).map(&:last)
  end

  def each_bfd(path)
    data = File.binread(path)
    off = 24
    out = []
    while off < data.bytesize
      sec, usec, incl = data.byteslice(off, 12).unpack('VVV')
      frame = data.byteslice(off + 16, incl)
      off += 16 + incl
      ip = frame.byteslice(14..)
      ihl = (ip.getbyte(0) & 0x0f) * 4
      udp = ip.byteslice(ihl..)
      next unless ip.getbyte(9) == 17 && udp.unpack('nn')[1] == 3784

      out << [sec + (usec / 1e6), Packet.new(ip.byteslice(12, 4).bytes.join('.'), ip.getbyte(8), udp.byteslice(8..))]
    end
    out
  end
end
