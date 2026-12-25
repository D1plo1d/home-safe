# Single pictures for another device

A camera of Home Secure's own can look at what another device does. That one asks it for a
picture at a moment of its choosing: a printer as each layer begins, for a time lapse.
Messages: [`proto/look.proto`](../../proto/look.proto). Code: `crates/hs-look`, with both
halves (`Looker`, `Shower`); the camera's side of it is in `crates/hs-camera`.

**Status:** tested with a simulated camera and messages that get lost, and in Chrome with
two simulated devices. Never on a chip.

## Who may look

The devices of the camera's group, and nobody else: their owner put them together with the
camera ([cluster](cluster.md#members-that-only-help)). What they say goes from machine to
machine, encrypted, and may get lost. Off means off: a camera that its owner has switched
off takes no pictures for others either, and says so.

## A picture

| Who | Says | |
|---|---|---|
| looks | `stay` | every three seconds: how do you stand? `awake`: pictures are wanted at any moment now |
| camera | `stands` | whether it works, how large its pictures are, and whether they are H.264 |
| looks | `look` | a picture, please, taken from now on. It has a number |
| camera | `piece` | 1024 bytes of it. As many as it takes, one after the other |
| looks | `missing` | which pieces have not come, when none has for 150 ms |
| looks | `enough` | it is all here, or no longer wanted |

- **The moment.** The camera makes a key frame at once, so the picture is of the next one that
  the sensor sees: some 50 ms after it was asked for. One that was already there is not sent.
- **Rest.** A camera with nothing else to do sleeps until somebody says `awake`, and again ten
  seconds after they last did.
- **How long it takes.** A picture of 1080p has some 130 kB, so 130 pieces. They come in well
  under a second. It is given up after six.
- **How many.** Up to eight devices may look through one camera.

To watch live, a browser connects to the camera itself
([pictures](pictures.md#what-another-device-sees)): no other device passes films on.
