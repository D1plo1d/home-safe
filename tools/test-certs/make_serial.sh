#!/bin/sh
# Makes certificates as some makers of machines put them in: one for the machine's serial
# number, as its common name and nowhere else, by a CA of the maker's own that says nothing
# about what its key is for. One is of version 3, and one of version 1. The outputs are
# committed; run this only to change them:
#   tools/test-certs/make_serial.sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf 'basicConstraints=critical,CA:TRUE\n' > "$work/ca.ext"
printf 'basicConstraints=CA:FALSE\n' > "$work/leaf.ext"
: > "$work/none.ext"
name='/C=CN/O=Maker Co., Ltd'
openssl genrsa -out "$work/ca.key" 2048 2> /dev/null
openssl req -new -key "$work/ca.key" -subj "$name/CN=Maker CA" -out "$work/ca.csr"
openssl x509 -req -in "$work/ca.csr" -signkey "$work/ca.key" -days 9000 -sha256 \
  -extfile "$work/ca.ext" -out "$work/ca.pem" 2> /dev/null
openssl genrsa -out maker-machine-key.pem 2048 2> /dev/null
openssl req -new -key maker-machine-key.pem -subj "/CN=01P00A000000001" -out "$work/leaf.csr"
for version in 1 3; do
  if [ $version = 3 ]; then ext="-extfile $work/leaf.ext"; else ext=""; fi
  # shellcheck disable=SC2086 # two words, or none
  openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -days 9000 \
    -sha256 -CAcreateserial $ext -out "$work/leaf$version.pem" 2> /dev/null
  openssl x509 -in "$work/leaf$version.pem" -outform der -out "maker-machine-v$version.der"
done
openssl x509 -in "$work/ca.pem" -outform der -out maker-root.der
cat "$work/leaf3.pem" "$work/ca.pem" > maker-machine-chain.pem
