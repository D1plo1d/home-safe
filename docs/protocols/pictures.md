# Pictures, version 1

What a machine's camera sees, live, in the app of its device. Implemented in
`crates/hs-device/src/pictures.rs` (feature `pictures`) and `web/bootstrap/www/watch.js`.

## What it is for, and what it is not

The chips that Home Secure runs on compress pictures one by one (JPEG), and no film: the
ESP32-S31 has hardware for the first and none for the second. So a film here is one picture
after the other, each whole in itself. That costs more bytes than H.264 would, and has a
use: a picture that does not get through is of no use to anybody, and of no harm either.
The next one is as good.

From that follows the rest:

- **The newest picture, always.** Nothing is queued. When the last picture has gone, the
  machine is asked for the newest there is. A slow connection shows fewer pictures, not
  older ones.
- **Datagrams, not streams.** A stream keeps what it sent until it arrives, in a buffer
  of 1 or 2 kB, which would allow it one buffer for each round trip. Datagrams need none:
  the picture itself is still in memory, and a piece that got lost is cut from it again.
- **Everything else first.** The machine says how many bytes a second pictures may take
  (`Machine::picture_room`), at any moment, down to none. No more than eight packets go
  before the platform's loop comes round, and one at a time while a request is being
  answered.

## Watching

| Request | Answer |
|---|---|
| `Request.watch`: true | `Answer.watching`: a key of 32 bytes, made for this |
| `Request.watch`: false | `Answer.watching`: empty |

Any user may ask. A device whose machine has no camera answers `01` (`BAD_REQUEST`). The key goes over the
[session](session.md) like everything else, so only this browser and the device have it.
Asking again gives another key, and starts from picture 1.

A browser that has said nothing for five seconds is not sent any more.

## A picture, sealed

The JPEG is cut into chunks of 16,384 bytes, the last one shorter. Each is encrypted with
AES-256-GCM under the key:

```text
nonce = number of the picture[4] ‖ number of the chunk, from 0[4] ‖ 0[4]
aad   = length of the JPEG[4]
chunk = ciphertext ‖ tag[16]
```

Numbers are big-endian. Pictures are counted from 1 for each key, so a nonce is used for
one plaintext only; a piece that is sent again is made again from the same bytes, and is
the same. A chunk that is missing, changed, moved, or from another picture does not
decrypt, and neither does a picture that was cut short.

This is the same second layer that everything has ([why](../architecture.md)), with
another cipher: the ESP32-S31 does this one in hardware, and browsers do it without
WebAssembly. Whoever could break the outer layer would see how large the pictures are and
when they go, and nothing in them.

## Pieces, device to browser

The sealed chunks, one behind the other, are cut into pieces of 1,120 bytes, the last one
shorter. Each is a WebTransport datagram:

```text
"P" (50) ‖ number of the picture[4] ‖ length of all sealed chunks[4] ‖ number of the piece, from 0[2] ‖ piece
```

It is not sealed as other datagrams are, because what is in it is. Those begin with a count of 64
bits, whose first byte is never `50`.

## What has come, browser to device

A datagram, sealed as others are:

```text
"S" (53) ‖ newest picture that is whole[4] ‖ up to eight times: picture[4] ‖ from piece[2] ‖ to before piece[2]
```

It is sent when a picture is whole, when pieces are missing, and otherwise every second.
Missing are pieces before the last one that came; and all others, once a later picture has begun
or nothing has come for 40 ms. A piece is asked for again after twice the time that they
have taken to come.

The device holds the picture that is going and the one before. It sends what is
missing before anything new. From how long pictures take to arrive it knows how much gets
through, and tells the machine (`Watched::gets`), which can make them larger or smaller.

## The app

A device's app runs in a frame, and is given pictures by the page:

| The app to the page | The page to the app |
|---|---|
| `{ homeSecure: 1, id, watch: true }` | `{ homeSecure: 1, id, response: true }`, or `error` |
| `{ homeSecure: 1, saw: number }` | `{ homeSecure: 1, shown: ArrayBuffer, number }`: a JPEG |

The next picture comes only after `saw`: an app that is slow to draw misses some, and
does not fall behind. While the page is hidden nothing is sent.

## What it costs

Counted on the chips' instruction set, for a kilobyte on its way out
([`device-timings.md`](../device-timings.md)):

| | Instructions |
|---|---:|
| On a stream, both layers in software | 175,000 |
| As a datagram, in software | 157,000 |
| As a datagram, encrypted by the ESP32-S31's hardware | 15,000 |

The last does not count what the hardware takes, nor the Wi-Fi driver. None of it has been
measured on a chip.
