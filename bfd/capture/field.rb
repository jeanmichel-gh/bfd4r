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

module BFD
  # A packet capture's fields, in the shape routescope's packet pane reads
  # and ospfv2's and isis's dissectors print (routescope
  # docs/design/bfd-capture.md):
  #
  #   { name:, offset:, length:, value:, show:, mask:, children: }
  #
  # offset and length are in octets from the start of the frame. mask is
  # a field's bits within its octets, big endian, for a field that is not
  # whole octets. value is what the wire holds: an Integer, or the octets
  # as hex. show is the text for a person. Keys with no value are left out.
  #
  # Control#to_capture and each Auth section's to_capture build theirs
  # with these; bfd/capture.rb, the layers below BFD, too.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, mask: nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:mask] = mask if mask
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets)
      octets.unpack1('H*')
    end

    # An interval in microseconds, as the wire has it, and in milliseconds.
    def interval(us)
      ms = us / 1000.0
      format('%d us (%s ms)', us, ms == ms.floor ? ms.to_i : ms)
    end
  end
end
