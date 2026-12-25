#!/bin/sh
# Builds the iPhone app and tests it in the iOS simulator against the simulated
# device, on a Mac with Xcode 26.4 or newer. Build the page and the device first:
#
#   web/bootstrap/build.sh
#   cargo build --release --manifest-path tools/device-sim/Cargo.toml
#
# IOS_DESTINATION picks another simulator; IOS_RESULT where the results go.
set -eu
cd "$(dirname "$0")/.."
sim=tools/device-sim/target/release/device-sim
work=$(mktemp -d)
"$sim" --site web/bootstrap/dist --state "$work/device.txt" --http-port 0 > "$work/told" 2> "$work/log" < /dev/null &
device=$!
trap 'kill $device 2>/dev/null || true; tail -n 25 "$work/log"' EXIT
for _ in $(seq 100); do [ -s "$work/told" ] && break; sleep 0.1; done
said() { python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())[sys.argv[2]])' "$work/told" "$1"; }
here="http://127.0.0.1:$(said control_port)"
# What starts with TEST_RUNNER_ reaches the tests, without that.
export TEST_RUNNER_HS_QUERY="room=$here&at=127.0.0.1:$(said udp_port)"
export TEST_RUNNER_HS_LINK="https://d1plo1d.github.io/home-safe/#$(said pairing)"
rm -rf "${IOS_RESULT:-$work/result.xcresult}"
xcodebuild test -project ios/HomeSecure.xcodeproj -scheme HomeSecure \
  -destination "${IOS_DESTINATION:-platform=iOS Simulator,name=iPhone 17}" \
  -derivedDataPath ios/build -resultBundlePath "${IOS_RESULT:-$work/result.xcresult}"
