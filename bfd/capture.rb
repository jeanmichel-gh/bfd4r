#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of BFD4R.
#
# BFD4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# BFD4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with BFD4R.  If not, see <http://www.gnu.org/licenses/>.
#++

require 'json'
require 'optparse'
require 'time'
require 'bfd/capture/field'
require 'bfd/capture/pcap'
require 'bfd/capture/frame'

module BFD
  # bfd4r-capture: BFD packets captured next to a router, dissected, one
  # JSON line each, as ospfv2 capture prints OSPF's (routescope
  # docs/design/bfd-capture.md):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame"}}   first
  #   {"packet": {"seq":, "time":, "length":, "hex":, "summary":, "fields":, "errors":}}
  #   {"error": "..."}                                            and the exit status is 1
  #
  # routescope runs it in a container of its own that shares the
  # router's network namespace: docker run --network container:NODE.
  #
  # Not loaded by bfd4r.rb: the daemon has no use for it.
  module Capture
    # RFC 5881 4: Control 3784, Echo 3785; RFC 5883 5: multihop 4784.
    FILTER = 'udp port 3784 or udp port 4784 or udp port 3785'

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE.
    def run(argv, out: $stdout)
      argv = argv.drop(1) if argv.first == 'capture'
      opts = { interface: 'eth0', filter: FILTER, count: nil, file: nil }
      OptionParser.new do |o|
        o.banner = 'usage: bfd4r-capture [-i IFACE] [-r FILE] [-f FILTER] [-c N]'
        o.on('-i', '--interface IFACE', 'where tcpdump captures, eth0 by default') { opts[:interface] = _1 }
        o.on('-r', '--read FILE', 'a pcap file, - for stdin, in place of tcpdump') { opts[:file] = _1 }
        o.on('-f', '--filter EXPR', "tcpdump's filter, \"#{FILTER}\" by default") { opts[:filter] = _1 }
        o.on('-c', '--count N', Integer, 'stop after N packets') { opts[:count] = _1 }
      end.parse!(argv)
      out.sync = true
      io, pid = source(opts)
      reader = Pcap.new(io)
      link = Frame::LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: 'frame' })
      reader.each.with_index(1) do |rec, seq|
        out.puts JSON.generate(packet: { seq: seq, time: rec.time.utc.iso8601(6), length: rec.length,
                                         hex: rec.data.unpack1('H*') }.merge(Frame.new(rec.data, link: link).to_h))
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        Process.kill('TERM', pid) rescue nil
        Process.wait(pid) rescue nil
      end
    end

    # The pcap stream: a file, stdin, or tcpdump on the interface.
    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == '-'
      return [File.open(opts[:file], 'rb'), nil] if opts[:file]

      r, w = IO.pipe
      pid = Process.spawn('tcpdump', '-U', '-n', '-s', '0', '-w', '-', '-i', opts[:interface], *opts[:filter].split,
                          out: w, err: File::NULL)
      w.close
      [r, pid]
    rescue Errno::ENOENT
      raise ArgumentError, 'tcpdump is not installed here'
    end
  end
end
