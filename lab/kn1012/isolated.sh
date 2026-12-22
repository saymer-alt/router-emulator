#!/usr/bin/env bash
set -euo pipefail
umask 077
exec unshare --user --map-root-user --net bash -euo pipefail -c '
test "$(readlink /proc/self/ns/net)" != "$1"
shift
ip link set lo up
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip -4 route show table main)"
test -z "$(ip -6 route show table main)"
if ip -4 route get 192.0.2.1 >/dev/null 2>&1 || ip -6 route get 2001:db8::1 >/dev/null 2>&1; then
    exit 1
fi
ulimit -c 0
exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
    env -u WAN_EXTRA -u LAN_EXTRA "$@"
' kn1012-isolated "$(readlink /proc/self/ns/net)" "$@"
