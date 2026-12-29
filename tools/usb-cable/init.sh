#!/bin/busybox sh
# The first program of the Linux that the adapter is plugged into. It looks after eth0 as a
# printer does: whatever the kernel calls that gets its address by DHCP.
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
echo 4 > /proc/sys/kernel/printk
say() { echo "guest: $*" > /dev/console; }
stop() { say "$*"; sync; poweroff -f; }
# Its own network card, which leads to the computer that this runs on, is not to be in the way.
ip link set eth0 name host0 && ip addr add 10.0.2.15/24 dev host0 && ip link set host0 up
for module in $(cat /modules/order); do insmod "/modules/$module" || stop "no module $module"; done
/plug 10.0.2.2 3240 || stop "could not be plugged in"
for _ in $(seq 60); do [ -d /sys/class/net/eth0 ] && break; sleep 1; done
[ -d /sys/class/net/eth0 ] || { ls /sys/class/net > /dev/console; dmesg | tail -40 > /dev/console; stop "there is no eth0"; }
say "eth0 is $(basename "$(readlink /sys/class/net/eth0/device/driver)") $(cat /sys/class/net/eth0/address)"
ip link set eth0 up
udhcpc -i eth0 -n -q -t 20 -T 1 -s /leased > /dev/console 2>&1 || { dmesg | tail -40 > /dev/console; stop "no address"; }
say "address $(ip -4 -o addr show eth0 | awk '{print $4}')"
[ -z "$(ip route | grep -E 'default.*eth0')" ] && say "no way out over eth0"
mkdir /www
# A megabyte: every 512 bytes the next number (`src/main.rs` knows).
cp /file /www/file
httpd -p 7125 -h /www
nc -l -p 7126 > /got
say "got $(wc -c < /got) bytes, which add up to $(od -An -v -tu1 /got | awk '{ for (i = 1; i <= NF; i++) s += $i } END { printf "%.0f", s }')"
stop "done"
