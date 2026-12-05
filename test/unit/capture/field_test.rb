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
require 'bfd/capture/field'

class CaptureField_Test < Test::Unit::TestCase
  include BFD

  def test_a_field_leaves_out_what_it_does_not_have
    assert_equal({ name: 'x', offset: 4, length: 2 }, Capture.field('x', 4, 2))
    assert_equal({ name: 'x', offset: 4, length: 1, value: 0, show: '0', mask: 0x10 },
                 Capture.field('x', 4, 1, 0, '0', mask: 0x10, children: []))
  end

  def test_an_interval_in_microseconds_and_milliseconds
    assert_equal '300000 us (300 ms)', Capture.interval(300_000)
    assert_equal '50500 us (50.5 ms)', Capture.interval(50_500)
    assert_equal '0 us (0 ms)', Capture.interval(0)
  end

  def test_hex
    assert_equal '00ff', Capture.hex("\x00\xff".b)
  end
end
