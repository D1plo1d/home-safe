# Single pictures for another device, and looking for things

A camera of Home Secure's own can look at what another device does. That one asks it for a
picture at a moment of its choosing: a printer as each layer begins, for a time lapse. Or it has
the camera [look for something](#looking-for-something) itself, and gets only where that is.
Messages: [`proto/look.proto`](../../proto/look.proto). Code: `crates/hs-look`, with both
halves (`Looker`, `Shower`); the camera's side of it is in `crates/hs-camera`.

**Status:** tested with a simulated camera and messages that get lost, and in Chrome with
two simulated devices. Never on a chip.

## Who may look

The devices of the camera's group, and nobody else: their owner put them together with the
camera ([cluster](cluster.md#members-that-only-help)). What they say goes from machine to
machine, encrypted, and may get lost. Off means off: a camera that its owner has switched
off takes no pictures for others either, and says so.

**A guest who may watch one thing** ([access](access.md)), a print say, connects to the camera like anybody
who watches live. The camera cannot know what is being printed, so whoever looks through it says so in
`stay` (`Looker::works_on`), by the name that passes have for it, and at once when that changes. The camera
shows itself to a guest only while one of those who look says that it is at work on that guest's thing, and asks
itself every second whether that still holds. It is over when something else is made, and ten seconds after
the device was last heard. The guest learns nothing else from the camera: not how it is set up, nor what it has
recorded. The device can claim to be making something that it is not, but it gets the camera's pictures as it
is, so that gives it nothing.

## A picture

| Who | Says | |
|---|---|---|
| looks | `stay` | every three seconds: how do you stand? `awake`: pictures are wanted at any moment now. `thing`: what it is at work on |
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

## Looking for something

A machine that puts parts on circuit boards has to know where they hang and where the board is. A
picture would take a tenth of a second and more to get there, and then a chip that has other
things to do would have to look at it. So the camera does it (`crates/hs-see`).

| Who | Says | |
|---|---|---|
| looks | `seek` | look for this, in a picture taken from now on. It has a number, counted with those of pictures. Said again until there is an answer, after 150 ms at first and less and less often |
| camera | `found` | where it is, how large, how it is turned and how sure that is; or that it is not there. And how large the picture was |

- **`round`**: a round mark or a hole that is about so wide, brighter or darker than what is round it.
- **`remember`**: nothing. The camera remembers this picture, for whoever asked, until it is switched off
  or gets another one to remember. It does so for two devices at most.
- **`thing`**: what is there that was not in that picture, in the smallest box that it fits in, whichever way that is turned.
  The camera may have made all of the picture brighter or darker since.

Places are in dots of the camera's pictures, in hundredths of one. What they are in millimetres
the one who asks finds out: it moves something by a known distance and asks again (`hs_see::Map`).

- **Which cameras can.** The ESP32-P4's looks at what comes from the sensor, before it is encoded. One with a
  webcam looks at its JPEGs. If the webcam makes H.264 it is asked for JPEGs, until a minute after the
  last question, so what is recorded meanwhile is that as well. A webcam that makes nothing but H.264
  cannot, and the camera says so.
- **How exact.** On 1500 drawn pictures, noisy and a little out of focus, marks were found to within 0.35 dots, and parts on a
  needle mostly to within a tenth of a dot and of a degree. In one or two of a hundred the needle's own
  edge was taken for one of the part's, some 3 dots off, or nothing was found. Tested on no real camera.

To watch live, a browser connects to the camera itself
([pictures](pictures.md#what-another-device-sees)): no other device passes films on.
