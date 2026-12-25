# A camera

`hs-camera` is what a camera of Home Secure's own does, whatever sees for it: it shows its
film live, records it to an SD card, and plays it back. Nothing of it is anywhere else: the
browser gets it from the camera, end to end encrypted, and the card is sealed with a key that
only this camera has ([card](protocols/card.md#anyone-can-take-it-out)).

Try it on a computer: `./try-it.sh filming`. The camera there looks at a house that is not
there, and its card is a file.

**Status:** built, and tested in Chrome with the simulated camera and card. No chip has run it.

## Recording

It records all the time, unless its owner says that it is only to be watched, or is off. Off
means off: nothing asks the camera for pictures then.

- **Files.** A film is one file, up to 256 MB or a hundredth of the room there is, called by
  the second it began in. The next begins at the key frame that there is no more room for, so
  none is lost between two. Its format is that of [recordings](protocols/pictures.md#recordings).
- **A full card.** The oldest makes way. How much there is room for is not known until the
  card is full for the first time; the film that was being written then is lost, up to 256 MB,
  and from then on the camera knows. The owner can also have recordings deleted after some days.
- **A power cut** loses two seconds: that is how often what is written is made to last.
- **The date.** What is recorded before the camera knows it (it learns it from the network) gets
  its time once it does. If it never did, the app shows it right before what came after.
- **Finding a moment.** No index is kept. A moment is about where it would be if every second
  took as many bytes, and from there on a key frame is known by its looks, and by the frames
  behind it. Those that were found, and one in four seconds of what is recorded since the last
  start, are remembered.
- **JPEGs.** Of a camera that makes no H.264, five pictures a second are recorded.
- **Flash.** What is known of the films is kept in the chip's flash four times a day, and
  otherwise read from the films again, as flash wears.

Several people can watch, each what their connection allows. A slow one has the camera make
less, but never less than what the recording is good for: what sees (`Eye::turn`) is told
whether it is recorded.

## The app

One screen: what the camera sees, and a line of time under a needle. Dragging the line goes
back, and shows what was there while it is dragged; let go, it plays from there; past its end it
is live again. Two fingers, or a wheel, spread it from a day to five minutes. A video of what
is under the needle is put together in the browser, without encoding anything again, and
saved or handed on.

The app and the camera speak `proto/camera.proto`. `crates/hs-camera/build.rs` makes the app
one file.

## Not there

- Sound.
- Recording only when something moves, or saying so. H.264 has what is needed for that in it.
- Copies on other devices. [Files](protocols/files.md) could be kept by the fleet, but a camera
  makes more in an hour than most devices have room for.
