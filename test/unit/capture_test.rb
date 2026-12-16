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
require 'open3'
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

  # A missing file is its own error, not a missing tcpdump.
  def test_a_missing_file_says_so
    assert_equal [1, [{ 'error' => 'No such file or directory @ rb_sysopen - /nonexistent.pcap' }]],
                 run_capture('-r', '/nonexistent.pcap')
  end

  # BFD under VLAN 100 and under QinQ (outer 10, inner 200), and not.
  def frames
    up = Control.new(state: :up, my_discr: 7, your_discr: 9).encode
    udp = [49_152, 3784, 8 + up.bytesize, 0].pack('nnnn') + up
    ip = [0x45, 0, 20 + udp.bytesize, 1, 0, 255, 17, 0, 10, 0, 0, 1, 10, 0, 0, 2].pack('CCnnnCCnC4C4') + udp
    macs = "\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01".b
    plain = macs + [0x0800].pack('n') + ip
    [plain, macs + [0x8100, 100, 0x0800].pack('nnn') + ip, macs + [0x88a8, 10, 0x8100, 200, 0x0800].pack('nnnnn') + ip]
  end

  def pcap(frames, link: 1)
    [0xa1b2c3d4, 2, 4, 0, 0, 65_535, link].pack('VvvVVVV') +
      frames.map { [1, 0, _1.bytesize, _1.bytesize].pack('VVVV') + _1 }.join
  end

  # What tcpdump keeps with the helper's filter. Reading a pcap with -r
  # skips the filter, so the frames go through tcpdump itself.
  def through_tcpdump(frames, filter)
    out, err, st = Open3.capture3('tcpdump', '-r', '-', '-w', '-', *filter.split, stdin_data: pcap(frames), binmode: true)
    assert st.success?, err
    Capture::Pcap.new(StringIO.new(out)).each.count
  end

  # A tagged frame was dropped: `udp port` reads the EtherType at octet 12.
  def test_tcpdump_keeps_tagged_frames
    omit 'tcpdump is not installed here' unless system('tcpdump --version >/dev/null 2>&1')
    assert_equal 3, through_tcpdump(frames, Capture::FILTER)
  end

  # On any, tcpdump 4.99.5 writes Linux cooked v2, link type 276, unless
  # asked for v1, and refuses `vlan` on v1.
  def test_any_takes_linux_cooked_v1
    any = Capture.tcpdump(interface: 'any', filter: Capture.filter('any'))
    assert_equal %w[tcpdump -U -n -s 0 -y LINUX_SLL -w - -i any], any.first(11)
    assert_equal Capture::FILTER_ANY.split, any.drop(11)
    assert_equal %w[tcpdump -U -n -s 0 -w - -i eth0] + Capture::FILTER.split,
                 Capture.tcpdump(interface: 'eth0', filter: Capture.filter('eth0'))
  end

  # On any, the filter lets through what is not IP, since a tag written in
  # the frame passes no protocol test there; the helper drops what is not
  # BFD, and counts only what it prints.
  def test_on_any_only_bfd_is_printed
    sll = ->(type, body) { [4, 1, 6].pack('nnn') + ("\x00" * 8).b + [type].pack('n') + body }
    arp = sll.(0x0806, ("\x00" * 28).b)
    bfd = sll.(0x8100, [100, 0x0800].pack('nn') + frames[0][14..])
    Tempfile.create('any') do |f|
      f.binmode
      f.write(pcap([arp, bfd, arp], link: 113))
      f.flush
      _, lines = run_capture('-i', 'any', '-r', f.path)
      assert_equal [[1, true]], lines[1..].map { [_1['packet']['seq'], _1['packet']['summary'].start_with?('BFD')] }
      _, lines = run_capture('-i', 'any', '-r', f.path, '-f', 'not ip')
      assert_equal 3, lines.size - 1, 'with a filter of its own, every frame'
    end
  end
end
