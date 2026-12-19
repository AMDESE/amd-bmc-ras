#!/bin/sh
# Runs the host unit tests with a private /var/lib (tmpfs) and a private D-Bus
# session bus, so nothing on the machine is touched.
# Usage: tests/run_tests.sh [build-dir]
set -eu
TEST_EXE="$(realpath "${1:-build}")/control-plane-test"
export TEST_EXE
exec unshare -rm sh -c '
  mount -t tmpfs tmpfs /var/lib
  mkdir -p /var/lib/amd-bmc-ras
  exec dbus-run-session -- sh -c "DBUS_SYSTEM_BUS_ADDRESS=\$DBUS_SESSION_BUS_ADDRESS exec \"\$TEST_EXE\""
'
