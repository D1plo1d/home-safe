# Pictures, version 1

What a machine's camera sees, live, in the app of its device. Implemented in
`crates/hs-device/src/pictures.rs` (feature `pictures`), `crates/hs-film` and
`web/bootstrap/www/watch.js`.

## What it is for, and what it is not

A film is made in one of two ways, and the device says with every picture which it is:

- **JPEG.** Every picture is whole in itself. It takes many bytes, and any picture can be
  left out: the next one is as good.
- **H.264.** Most pictures say only what changed since the one before. That takes a small
  part of the bytes, and none can be left out, up to the next *key frame*, which needs no
  other.

Who makes them depends on the product: the ESP32-P4 has hardware for H.264. The ESP32-S31
has some for JPEG only, and can pass on what a USB camera makes ([guide](../usb-camera.md)).

From that follows the rest:

- **What is newest, always.** Nothing piles up. Of JPEGs the newest there is goes when the
  last one has gone. H.264 goes in order, and whoever is more than 15 pictures behind goes
  on at a later key frame, which the camera is asked for (`hs_film::Reel`). A slow
  connection shows fewer pictures, not older ones.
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

The picture is cut into chunks of 16,384 bytes, the last one shorter. Each is encrypted with
AES-256-GCM under the key:

```text
nonce = number of the picture[4] ‖ number of the chunk, from 0[4] ‖ 0[4]
aad   = kind[1] ‖ length of the picture[3]
chunk = ciphertext ‖ tag[16]
```

Numbers are big-endian. The kind is `0` for a JPEG, `1` for a key frame and `2` for H.264
that needs the picture with the number before. H.264 has start codes (Annex B), and key
frames begin with the parameter sets. Pictures are counted from 1 for each key, so a nonce is used for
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
"P" (50) ‖ number of the picture[4] ‖ kind[1] ‖ length of all sealed chunks[3] ‖ number of the piece, from 0[2] ‖ piece
```

It is not sealed as other datagrams are, because what is in it is. Those begin with a count of 64
bits, whose first byte is never `50`.

## What has come, browser to device

A datagram, sealed as others are:

```text
"S" (53) ‖ newest picture that can be shown[4] ‖ up to eight times: picture[4] ‖ from piece[2] ‖ to before piece[2]
```

It is sent when a picture is whole, with all that it needs, when pieces are missing, and otherwise every second.
Missing are pieces before the last one that came; and all others, once a later picture has begun
or nothing has come for 40 ms. A piece is asked for again after twice the time that they
have taken to come.

Of JPEGs the device holds the picture that is going and the one before. Of H.264 it holds
all until the browser has them, 30 at most, and then waits. It sends what is
missing before anything new. From how long pictures take to arrive it knows how much gets
through, and tells the machine (`Watched::gets`), which can make them larger or smaller.

## The app

A device's app runs in a frame, and is given pictures by the page:

| The app to the page | The page to the app |
|---|---|
| `{ homeSecure: 1, id, watch: true }` | `{ homeSecure: 1, id, response: true }`, or `error` |
| `{ homeSecure: 1, saw: number }` | `{ homeSecure: 1, shown: ArrayBuffer, number, kind }` |

The next JPEG comes only after `saw`. H.264 comes in order without waiting, and an app that
is 20 pictures behind is given none until the next key frame. Either way one that is slow
to draw misses some, and does not fall further behind. While the page is hidden nothing is
sent.

### What another device sees

A camera can be [there to help](cluster.md#members-that-only-help) the app's device. The app
says `{ homeSecure: 1, id, see }`, with what its device calls the camera (the first 8 bytes of
its identity, in hex), and gets what that one sees in the same way; an empty `see` ends it. The
page connects to the camera itself for that, beside the app's own device, which has no part in
it. So whoever looks has to be let in by the camera too: `error` says so if they are not. If the
camera is gone later, the page says `{ homeSecure: 1, unseen: true }`.

An app does not have to know any of this: [`web/film/film.js`](../../web/film/film.js) is
for a product's build to put into its app. `live(canvas, failed)` shows the camera, in
whichever way it makes its pictures, and returns what stops it; `live(canvas, failed, camera)`
that of another device. H.264 is decoded by the
browser (WebCodecs), which Chrome, Edge and Safari can, and Firefox on a computer.

## Films in files

A recording is a file ([files](files.md)) that begins with `HSFILM1` and a line feed.
Behind it come the pictures:

```text
kind[1] ‖ length of the picture[4] ‖ milliseconds since the first picture[4] ‖ picture
```

Nothing in it says how long it is: one that was cut short is a film that ends earlier. A
picture of no bytes ends it too, as what follows may be there to fill the file up.
`video(file, apart)` of `film.js` makes an MP4 of it in the browser, for a `<video>` and for
saving. H.264 goes into that as it is; JPEGs are encoded there. With `apart` every
picture is shown for so many milliseconds, which makes a time lapse.

## What it costs

Counted on the chips' instruction set, for a kilobyte on its way out
([`device-timings.md`](../device-timings.md)):

| | Instructions |
|---|---:|
| On a stream, both layers in software | 175,000 |
| As a datagram, in software | 157,000 |
| As a datagram, encrypted by the ESP32-S31's hardware | 15,000 |

A film of 1920×1080 with 30 pictures a second takes about 500 kB a second as H.264, and ten
times that or more as JPEGs.

The last row does not count what the hardware takes, nor the Wi-Fi driver. None of it has been
measured on a chip.
