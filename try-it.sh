#!/bin/sh
# Runs a Home Secure device on this computer, and the app for it.
#
#   ./try-it.sh          start the device (it remembers being set up)
#   ./try-it.sh fresh    start a brand-new device
#   ./try-it.sh phone    start it so that a phone can set it up and use it:
#                        on your network, listening through this computer's
#                        microphone, with a QR code to scan. Like most
#                        devices it has no speaker: it answers with its
#                        light, drawn at the bottom of the terminal
#   ./try-it.sh phone speaker
#                        the same, for a device that has a speaker: it also
#                        answers through this computer's speakers
#   ./try-it.sh phone camera
#                        the same, and the phone is not told where the device
#                        is: it has to read the address from the device's
#                        light with its camera. The light is shown big on a
#                        page to open on this computer
#   ./try-it.sh filming  start a Home Secure camera instead, which looks at a
#                        house and records it (docs/camera.md)
#
# The words combine: ./try-it.sh fresh phone
#
# Needs Rust with the WebAssembly target (rustup target add
# wasm32-unknown-unknown) and Chrome. It prints the address to open.
#
# For a phone, the app has to come from an https address (browsers allow a
# page to use the microphone and reach devices only from one). By default
# that is this repository's GitHub Pages site; set HS_APP to use another.
# On Linux, the microphone (and speakers) need the ALSA headers
# (libasound2-dev on Debian and Ubuntu).
set -eu
cd "$(dirname "$0")"
state="${HS_STATE:-target/try-it-device.txt}"
fresh=
phone=
speaker=
camera=
filming=
for word in "$@"; do
  case "$word" in
    fresh) fresh=1 ;;
    phone) phone=1 ;;
    speaker) speaker=1 ;;
    camera) camera=1 ;;
    filming) filming=1 ;;
    *) echo "try-it.sh: unknown word '$word' (fresh, phone, speaker, camera, filming)" >&2; exit 2 ;;
  esac
done
device=device-sim
if [ -n "$filming" ]; then
  device=camera-sim
  state="$state.camera"
  HS_CARD="${HS_CARD:-$state.card}"
  export HS_CARD
fi
if [ -n "$fresh" ] && [ -f "$state" ]; then
  rm -f -- "$state"
fi
mkdir -p "$(dirname "$state")"

# Where GitHub Pages serves this repository: https://<owner>.github.io/<name>
pages_address() {
  git config --get remote.origin.url 2>/dev/null \
    | sed -n 's#^.*github\.com[:/]\([^/]*\)/\([^/]*\)$#\1 \2#p' \
    | sed 's/\.git$//' \
    | {
      read -r owner name || return 1
      echo "https://$(echo "$owner" | tr '[:upper:]' '[:lower:]').github.io/$name"
    }
}

features=
set -- --site web/bootstrap/dist --state "$state" --http-port "${PORT:-8080}"
if [ -n "$phone" ]; then
  app="${HS_APP:-$(pages_address || true)}"
  if [ -z "$app" ]; then
    echo "try-it.sh: set HS_APP to the https address the app is hosted at" >&2
    exit 2
  fi
  features="--features audio"
  set -- "$@" --lan --sound --app "$app"
  if [ -z "$speaker" ]; then
    set -- "$@" --no-speaker
  fi
  if [ -n "$camera" ]; then
    set -- "$@" --no-hint
  fi
fi

echo "Building the app and the device (the first time takes a few minutes)..."
web/bootstrap/build.sh >/dev/null
# shellcheck disable=SC2086 # $features is empty or two words
cargo build --quiet --release --locked --manifest-path tools/device-sim/Cargo.toml $features
exec "tools/device-sim/target/release/$device" "$@"
