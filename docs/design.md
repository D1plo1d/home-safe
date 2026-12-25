# How the app should feel

The owner's standing instruction (2026-12-15, and again 2026-12-16): the
experience is meant to be **seamless, intuitive and minimal, the way
Google's or Apple's designers would make it**. Care goes into finding a
flow that feels natural, not merely one that works: if a screen or a step
feels clunky, that is a defect to fix, not a matter of taste. Every change
to what people see is judged against this.

What that has meant so far, as rules to keep:

- **One screen, one purpose.** A screen people visit often holds only what
  they came for. The list of devices holds devices; the account and the
  backup file are behind the gear (Settings), because they are wanted
  rarely and would be clutter every time someone opens a device.
- **Change things where they are.** Moving or removing a device happens in
  the list itself (hold and drag; swipe away), with rows sliding aside and
  folding up, not on a separate screen or with a dialog.
- **Undo, not "are you sure?".** Something taken away can be had back for a
  few seconds; a confirmation step is for what cannot be undone.
- **Gestures people already know, with a visible way too.** Hold to move and
  swipe to remove are how phones work; "Edit" shows the same as buttons
  (and arrow keys) for anyone who does not know or cannot use them. A
  one-line hint says it the first time it matters, and never again.
- **Nothing happens by itself that the person did not ask for.** Opening the
  app shows the devices; it connects to the one picked.
- **Gentle motion.** Things fade and slide; nothing flashes. A drawn light
  changes at most about once a second and dims rather than going out.
- **The simple choice is the default; advanced ones wait to be picked.**
  After setup the app asks how to reach the device with "Local access
  only" already chosen; "Access from anywhere with Tailscale" is there for
  people who use it, and Settings offers it later (the owner, 2026-12-20).
- **Take the best way, do not ask which.** A device may be set up through
  another one near it, over Bluetooth, by sound or over its own Wi-Fi. The app
  takes the best one there is and says nothing of the others until that one has
  let the person down; then one button offers the next. (Going through
  another device waits for the radio links to be switched on; if none of the person's
  devices reaches the new one, nobody has done anything wrong: the app goes to the
  next way without being asked.)
- **Have it ready before it is needed.** What a person will need when their Wi-Fi is
  down (the name and password of the device's own) is kept while it is up, and shown
  at the moment they are stuck, not before.
- **Plain words.** Say what happened and what to do, in the person's terms.
- **No question the app could answer itself** (the Wi-Fi of the last device is there for
  the next, in one line with "Use another" beside it), and no permission it does not
  need (the microphone was dropped once the device no longer answers by
  sound).
- **Look before shipping.** Changes to screens are checked at phone size
  (390 by 844) in screenshots, including the moments in between: a row
  held, a row swiped, a message showing.
