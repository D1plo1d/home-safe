#!/bin/sh
# Plugs the USB network adapter of `hs-usbnet` into a real Linux, in QEMU:
#   tools/usb-cable/run.sh
# Linux's own driver takes it, calls it eth0, gets an address, and files go both ways.
# Needs qemu-system-x86, busybox-static, cpio, zstd, a C compiler, and Ubuntu's or Debian's
# packages, of which it fetches a kernel (KERNEL=<version> for another one).
set -eu
cd "$(dirname "$0")"
work=target/linux
mkdir -p "$work"
cargo build --release --locked
version=${KERNEL:-$(apt-cache depends linux-image-generic | sed -n 's/.*Depends: linux-image-\([0-9][^ ]*\)$/\1/p' | head -1)}
if [ ! -d "$work/$version" ]; then
  mkdir -p "$work/debs"
  ls "$work"/debs/*"$version"*.deb > /dev/null 2>&1 || (cd "$work/debs" && apt-get download -qq "linux-image-$version" "linux-modules-$version" &&
    # Up to Ubuntu 24.04 some of the drivers are in a package of their own.
    if apt-cache show "linux-modules-extra-$version" > /dev/null 2>&1; then apt-get download -qq "linux-modules-extra-$version"; fi)
  for deb in "$work"/debs/*"$version"*.deb; do dpkg-deb -x "$deb" "$work/$version.part"; done
  mv "$work/$version.part" "$work/$version"
fi
root=$work/root
rm -rf "$root"
mkdir -p "$root/bin" "$root/modules" "$root/proc" "$root/sys" "$root/dev"
cp "$(command -v busybox)" "$root/bin/busybox"
cc -static -O1 -o "$root/plug" plug.c
install -m 755 init.sh "$root/init"
install -m 755 leased.sh "$root/leased"
python3 -c 'import sys; sys.stdout.buffer.write(b"".join(bytes([i % 256]) * 512 for i in range(2048)))' > "$root/file"
for name in mii usbnet cdc_ether cdc_ncm usbip-core vhci-hcd; do
  file=$(find "$work/$version" -name "$name.ko*" | head -1)
  case "$file" in
    *.zst) zstd -q -d -c "$file" > "$root/modules/$name.ko" ;;
    *.ko) cp "$file" "$root/modules/$name.ko" ;;
    # In the kernel itself, as some are in newer ones.
    *) grep -rqs --include=modules.builtin "/$name.ko" "$work/$version" || { echo "Linux $version has no $name" >&2; exit 1; }
       continue ;;
  esac
  echo "$name.ko" >> "$root/modules/order"
done
(cd "$root" && find . | cpio -o -H newc --quiet) | gzip > "$work/root.gz"
log=$work/linux.log
rm -f "$log"
timeout 240 target/release/usb-cable > "$work/device.log" 2>&1 & device=$!
timeout 240 qemu-system-x86_64 -cpu max -m 512 -nographic -no-reboot -accel "${ACCEL:-tcg}" \
  -kernel "$work/$version/boot/vmlinuz-$version" -initrd "$work/root.gz" \
  -append "console=ttyS0 quiet panic=-1 net.ifnames=0" \
  -netdev user,id=n -device virtio-net-pci,netdev=n < /dev/null > "$log" 2>&1 || true
failed=0
wait "$device" || failed=1
grep -a 'usb-cable:\|panicked' "$work/device.log"
grep -a -o 'guest: .*' "$log" | tr -d '\r'
check() { grep -a -q "$1" "$2" || { echo "missing: $1"; failed=1; }; }
check 'guest: eth0 is cdc_ncm 40:4c:ca:51:0a:07' "$log"
check 'guest: address 10.72.84.2/24' "$log"
check 'guest: no way out over eth0' "$log"
sum=$(sed -n 's/.*add up to //p' "$work/device.log")
check "guest: got 3145728 bytes, which add up to $sum" "$log"
[ "$failed" = 0 ] || { tail -60 "$log"; exit 1; }
echo "usb-cable: a real Linux takes it"
