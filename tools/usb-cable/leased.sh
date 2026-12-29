#!/bin/busybox sh
# What udhcpc calls with what it was given.
[ "$1" = bound ] || [ "$1" = renew ] || exit 0
ip addr flush dev "$interface"
ip addr add "$ip/${mask:-24}" dev "$interface"
echo "guest: router '$router' dns '$dns'" > /dev/console
[ -z "$router" ] || ip route add default via "$router" dev "$interface"
