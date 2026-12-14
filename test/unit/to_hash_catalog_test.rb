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
require 'bfd/control'
require_relative 'to_hash_catalog'

class ToHashCatalog_Test < Test::Unit::TestCase
  include BFD

  # Every class that encodes a part of a packet.
  def codec_classes
    [Control] + ObjectSpace.each_object(Class).select { |c| c < Auth::Section && c.subclasses.empty? }
  end

  def build(klass, hash)
    klass == Control ? Control.new(hash) : Auth.new(hash)
  end

  def test_each_entry_round_trips_through_its_hash_and_its_octets
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = build(klass, hash)
      assert_instance_of klass, object, hash.inspect
      assert_equal hash, object.to_hash, klass.name
      assert_equal hash, build(klass, object.encode).to_hash, "#{klass.name} from the wire"
    end
  end

  # Read alone or copied, an object keeps every octet it is given, past
  # its own length too, and writes them back; its hash brings them back
  # too. A section keeps them in its password, digest or data.
  def test_octets_past_an_entry_are_kept_every_way_in
    ToHashCatalog::ENTRIES.each do |klass, hash|
      wire = build(klass, hash).encode + "\xde\xad".b
      alone = build(klass, wire)
      { 'alone' => alone, 'a copy' => klass.new(alone), 'from its hash' => build(klass, alone.to_hash) }.each do |way, other|
        assert_equal wire.unpack1('H*'), other.to_shex, "#{klass.name} #{way}: #{hash.inspect}"
      end
    end
  end

  # In a Control packet, a section is handed only its Auth Len's octets;
  # the rest is the trailer. The packet gives back the same octets.
  def test_a_section_in_a_control_packet_keeps_its_octets
    ToHashCatalog::ENTRIES.each do |klass, hash|
      next if klass == Control

      section = build(klass, hash)
      control = Control.new(state: :up, auth: hash, trailer: "\xde\xad".b)
      wire = control.encode
      assert_equal section.to_shex, wire.byteslice(Control::SIZE, section.encode.bytesize).unpack1('H*'), hash.inspect
      read = Control.new(wire)
      assert_equal wire.unpack1('H*'), read.to_shex, hash.inspect
      take = section.auth_len.clamp(2, wire.bytesize - Control::SIZE)
      assert_equal wire.byteslice(Control::SIZE, take).unpack1('H*'), read.auth.to_shex, hash.inspect
    end
  end

  def test_every_codec_class_has_an_entry
    assert_equal 5, codec_classes.size, 'discovery found the five classes'
    assert_equal codec_classes.map(&:name).sort, ToHashCatalog::ENTRIES.map { _1[0].name }.uniq.sort
  end
end
