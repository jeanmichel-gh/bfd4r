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
require 'bfd/capture/frame'
require 'bfd/capture/pcap'
require_relative '../../support/capture_check'

class CaptureFrame_Test < Test::Unit::TestCase
  include BFD
  include CaptureCheck

  FIXTURES = Dir['test/fixtures/*.pcap'].sort

  UP = Control.new(state: :up, my_discr: 7, your_discr: 9, desired_min_tx: 300_000, required_min_rx: 300_000)

  def frames(path) = Capture::Pcap.new(File.open(path, 'rb')).each.map(&:data)

  # The frame's fields, as one field over the whole frame.
  def whole(octets, link: :ethernet)
    d = Capture::Frame.new(octets, link: link).to_h
    [{ name: 'frame', offset: 0, length: octets.bytesize, children: d[:fields] }, d]
  end

  def eth(type, vlan: nil)
    out = String.new
    out << "\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01".b
    out << [0x8100, vlan].pack('nn') if vlan
    out << [type].pack('n')
  end

  def udp(dport, payload, sport: 49_152) = [sport, dport, 8 + payload.bytesize, 0].pack('nnnn') + payload

  def ipv4(body, ttl: 255, proto: 17)
    h = [0x45, 0, 20 + body.bytesize, 1, 0, ttl, proto, 0, 10, 0, 0, 1, 10, 0, 0, 2].pack('CCnnnCCnC4C4')
    sum = h.unpack('n*').sum
    sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
    h[10, 2] = [~sum & 0xffff].pack('n')
    h + body
  end

  def ipv6(body, hop: 255)
    [0x6000_0000, body.bytesize, 17, hop].pack('NnCC') + ([0xfe80] + [0] * 6 + [1]).pack('n8') +
      ([0xfe80] + [0] * 6 + [2]).pack('n8') + body
  end

  def test_every_frame_of_every_fixture_reads_to_its_last_bit
    count = 0
    FIXTURES.each do |path|
      frames(path).each do |octets|
        top, d = whole(octets)
        assert_capture_reads(octets, top)
        assert_match(/\ABFDv1, Control, State /, d[:summary], path)
        assert_equal [], d[:errors], path
        count += 1
      end
    end
    assert_operator count, :>, 100
  end

  def test_the_layers_and_their_summaries
    d = Capture::Frame.new(eth(0x0800) + ipv4(udp(3784, UP.encode))).to_h
    assert_equal ['Ethernet', 'IPv4', 'UDP', 'BFD Control'], d[:fields].map { _1[:name] }
    assert_equal ['10.0.0.1 > 10.0.0.2', '49152 > 3784'], d[:fields][1..2].map { _1[:show] }
    assert_equal '3784 BFD control', d[:fields][2][:children][1][:show]
    assert_equal 42, d[:fields][3][:offset]
    assert_equal UP.to_s, d[:summary]
  end

  def test_ipv6_and_its_hop_limit
    octets = eth(0x86dd) + ipv6(udp(3784, UP.encode), hop: 254)
    top, d = whole(octets)
    assert_capture_reads(octets, top)
    assert_equal 'fe80::1 > fe80::2', d[:fields][1][:show]
    assert_equal 62, d[:fields][3][:offset]
    assert_equal ['ttl_not_255: TTL 254 (RFC 5881 5) (discard)'], d[:errors]
  end

  def test_a_vlan_tag
    octets = eth(0x0800, vlan: 100) + ipv4(udp(3784, UP.encode))
    top, d = whole(octets)
    assert_capture_reads(octets, top)
    assert_equal 'VLAN 100', d[:fields][0][:children][2][:show]
    assert_equal 46, d[:fields][3][:offset]
  end

  # RFC 5881 5's TTL rule is one hop's: a multihop packet (RFC 5883) at
  # TTL 250 has no finding.
  def test_multihop_has_no_ttl_rule
    d = Capture::Frame.new(eth(0x0800) + ipv4(udp(4784, UP.encode), ttl: 250)).to_h
    assert_equal [], d[:errors]
    assert_equal "#{UP} (multihop)", d[:summary]
    d = Capture::Frame.new(eth(0x0800) + ipv4(udp(3784, UP.encode), ttl: 250)).to_h
    assert_equal ['ttl_not_255: TTL 250 (RFC 5881 5) (discard)'], d[:errors]
  end

  def test_an_echo_packet_is_octets
    octets = eth(0x0800) + ipv4(udp(3785, "\x01\x02\x03".b))
    top, d = whole(octets)
    assert_capture_reads(octets, top)
    assert_equal ['BFD Echo', '010203'], d[:fields].last.values_at(:name, :value)
    assert_equal 'BFD Echo, length: 3', d[:summary]
  end

  def test_the_findings_of_a_lying_packet
    bad = Control.new(state: :up, my_discr: 0, your_discr: 9, length: 30)
    d = Capture::Frame.new(eth(0x0800) + ipv4(udp(3784, bad.encode))).to_h
    assert_equal %i[length_over_payload my_discr_zero], d[:errors].map { _1[/\A\w+/].to_sym }
  end

  # On any the helper keeps what this says is BFD: cut short too.
  def test_what_is_bfd
    assert Capture::Frame.new(eth(0x0800) + ipv4(udp(3784, UP.encode))).bfd?
    assert Capture::Frame.new(eth(0x0800) + ipv4(udp(3784, UP.encode[0, 10]))).bfd?
    refute Capture::Frame.new(eth(0x0800) + ipv4(udp(53, UP.encode))).bfd?
    refute Capture::Frame.new(eth(0x0806) + ("\x00" * 28).b).bfd?
  end

  def test_a_bfd_packet_too_short
    octets = eth(0x0800) + ipv4(udp(3784, "\x20\x40".b))
    top, d = whole(octets)
    assert_capture_reads(octets, top)
    assert_equal 'truncated', d[:fields].last[:name]
    assert_match(/\Atruncated/, d[:errors].first)
    assert_equal 'not BFD', d[:summary]
  end

  def test_a_frame_cut_short_never_raises
    full = eth(0x0800) + ipv4(udp(3784, UP.encode))
    (0...full.bytesize).each do |n|
      top, = whole(full.byteslice(0, n))
      assert_capture_reads(full.byteslice(0, n), top) if n.positive?
    end
  end

  def test_not_ip_and_not_udp
    d = Capture::Frame.new(eth(0x0806) + "\x00\x01".b).to_h
    assert_equal ['ethertype 0x0806 is not IP'], d[:errors]
    assert_equal 'data', d[:fields].last[:name]
    d = Capture::Frame.new(eth(0x0800) + ipv4("\x00\x00".b, proto: 6)).to_h
    assert_equal 'payload', d[:fields].last[:name]
  end

  def test_a_wrong_ipv4_checksum
    octets = eth(0x0800) + ipv4(udp(3784, UP.encode))
    octets.setbyte(24, octets.getbyte(24) ^ 1)
    d = Capture::Frame.new(octets).to_h
    assert_equal ['IPv4 header checksum is wrong'], d[:errors]
  end

  def test_a_linux_cooked_capture
    octets = [0, 1, 6].pack('nnn') + ("\x00" * 8).b + [0x0800].pack('n') + ipv4(udp(3784, UP.encode))
    top, d = whole(octets, link: :sll)
    assert_capture_reads(octets, top)
    assert_equal 44, d[:fields].last[:offset]
  end

  def test_padding_after_the_ip_packet
    octets = eth(0x0800) + ipv4(udp(3784, UP.encode)) + ("\x00" * 4).b
    top, d = whole(octets)
    assert_capture_reads(octets, top)
    assert_equal 'padding', d[:fields].last[:name]
  end
  # A tag after the cooked header: tcpdump on any puts back the tag the
  # kernel took off the frame, with protocol 0x8100 in the header.
  def test_a_linux_cooked_capture_with_a_vlan_tag
    octets = [4, 1, 6].pack('nnn') + ("\x00" * 8).b + [0x8100, 100, 0x0800].pack('nnn') + ipv4(udp(3784, UP.encode))
    top, d = whole(octets, link: :sll)
    assert_capture_reads(octets, top)
    assert_equal [], d[:errors]
    assert_equal 'VLAN 100', d[:fields][0][:children].find { _1[:name] == 'VLAN tag' }[:show]
    assert_equal 48, d[:fields].last[:offset]
  end
end
