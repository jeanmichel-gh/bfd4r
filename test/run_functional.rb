#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of BFD4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# Runs every functional test under test/functional: the programs and
# sessions together in one process, on a manual clock. No root, no
# network. The same command works on a laptop, in Docker and in CI:
#
#   ruby test/run_functional.rb

root = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(root) unless $LOAD_PATH.include?(root)
Dir.chdir(root)

require 'test/unit'
Dir['test/functional/**/*_test.rb'].sort.each { |f| require "./#{f}" }
