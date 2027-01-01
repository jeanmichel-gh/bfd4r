#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of BFD4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# The entry point: requires the whole library.
require 'bfd/version'
require 'bfd/auth'
require 'bfd/control'
require 'bfd/validation'
require 'bfd/runtime/clock'
require 'bfd/runtime/scheduler'
require 'bfd/session'
require 'bfd/fault'
require 'bfd/behaviour'
require 'bfd/daemon/core'
require 'bfd/daemon/loopback'
require 'bfd/runtime/loop'
require 'bfd/sim/injector'
