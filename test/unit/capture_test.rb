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
require 'json'
require 'stringio'
require 'tempfile'
require 'bfd/capture'

# bfd4r-capture's lines, from a pcap file in place of tcpdump.
class Capture_Test < Test::Unit::TestCase
  include BFD

  def run_capture(*argv)
    out = StringIO.new
    status = Capture.run(argv, out: out)
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def test_the_capture_line_then_one_line_a_packet
    status, lines = run_capture('-r', 'test/fixtures/frr-bird.pcap', '-c', '3')
    assert_equal 0, status
    assert_equal({ 'interface' => nil, 'file' => 'test/fixtures/frr-bird.pcap', 'link' => 'ethernet',
                   'filter' => Capture::FILTER, 'unit' => 'frame' }, lines[0]['capture'])
    assert_equal [1, 2, 3], lines[1..].map { _1['packet']['seq'] }
    first = lines[1]['packet']
    assert_equal %w[seq time length hex summary fields errors], first.keys
    assert_equal ['2026-11-20T05:18:16.610887Z', 66], first.values_at('time', 'length')
    assert_equal first['length'] * 2, first['hex'].size
  end

  def test_a_first_word_capture_is_dropped
    assert_equal run_capture('-r', 'test/fixtures/auth-simple.pcap', '-c', '1'),
                 run_capture('capture', '-r', 'test/fixtures/auth-simple.pcap', '-c', '1')
  end

  def test_every_packet_without_a_count
    _, lines = run_capture('-r', 'test/fixtures/auth-simple.pcap')
    assert_equal Capture::Pcap.new(File.open('test/fixtures/auth-simple.pcap', 'rb')).each.count, lines.size - 1
  end

  def test_errors_are_a_line_and_status_1
    Tempfile.create('not-pcap') do |f|
      f.write('hello, this is not a pcap file')
      f.flush
      assert_equal [1, [{ 'error' => 'not a pcap stream (magic 0x6c6c6568)' }]], run_capture('-r', f.path)
    end
    Tempfile.create('raw-ip') do |f|
      f.write([0xa1b2c3d4, 2, 4, 0, 0, 65_535, 101].pack('VvvVVVV'))
      f.flush
      assert_equal [1, [{ 'error' => 'link type 101 is not supported' }]], run_capture('-r', f.path)
    end
    status, lines = run_capture('--nope')
    assert_equal [1, 'invalid option: --nope'], [status, lines[0]['error']]
  end
end
