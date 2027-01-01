#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of BFD4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'bfd/daemon/api'
require 'bfd/daemon/events'

# docs/daemon.md lists the API's methods and the event kinds; the code
# is the measure.
class DaemonDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/daemon.md', __dir__))

  def test_every_method_is_in_the_table_and_no_other
    listed = DOC.scan(/^\| `([\w.]+)` \|/).flatten.sort
    assert_equal BFD::Daemon::Api.names, listed
  end

  def test_the_event_kinds
    BFD::Daemon::Events::KINDS.each { |k| assert_match(/`#{k}`/, DOC, k.to_s) }
  end
end
