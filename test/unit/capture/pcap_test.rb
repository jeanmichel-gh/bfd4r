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

require 'test/unit'
require 'stringio'
require 'bfd/capture/pcap'

class CapturePcap_Test < Test::Unit::TestCase
  include BFD

  def header(magic, link: 1, order: 'V')
    [magic, 2, 4, 0, 0, 65_535, link].pack("#{order}#{order == 'V' ? 'vv' : 'nn'}#{order * 4}")
  end

  def record(sec, frac, data, order: 'V') = [sec, frac, data.bytesize, data.bytesize + 2].pack(order * 4) + data

  def test_microseconds_little_endian
    r = Capture::Pcap.new(StringIO.new(header(0xa1b2c3d4) + record(1, 500_000, 'ab')))
    assert_equal 1, r.link
    rec = r.next
    assert_equal ['ab', 4, 1.5], [rec.data, rec.length, rec.time.to_f]
    assert_nil r.next
  end

  def test_nanoseconds_big_endian
    io = StringIO.new(header(0xa1b23c4d, link: 113, order: 'N') + record(2, 250_000_000, 'x', order: 'N'))
    r = Capture::Pcap.new(io)
    assert_equal [113, 2.25], [r.link, r.next.time.to_f]
  end

  def test_what_is_not_a_pcap_stream
    assert_raise(Capture::Pcap::Error) { Capture::Pcap.new(StringIO.new('')) }
    assert_raise(Capture::Pcap::Error) { Capture::Pcap.new(StringIO.new("\x00" * 24)) }
    damaged = header(0xa1b2c3d4) + [0, 0, 300_000, 0].pack('V4')
    assert_raise(Capture::Pcap::Error) { Capture::Pcap.new(StringIO.new(damaged)).next }
  end

  def test_a_record_cut_short_ends_the_stream
    r = Capture::Pcap.new(StringIO.new(header(0xa1b2c3d4) + record(1, 0, 'abcd')[0..-3]))
    assert_nil r.next
  end
end
