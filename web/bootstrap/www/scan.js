// Looks for a QR code with the camera (docs/protocols/join.md). Fetched only then. Phones have that in their
// own camera; this is for a computer, and for somebody who opened the page first. The reading is in web/scan.

// Shows what the camera sees in `video`, and resolves to what `use` makes of the first code that it makes
// something of. Rejects when `signal` aborts.
export async function look(video, signal, call, use) {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: false,
    video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
  });
  try {
    signal.throwIfAborted();
    video.srcObject = stream;
    await video.play();
    // Of a large picture, all of it made smaller, and in turns its middle as it is: a code is in the one or the other.
    const high = Math.min(video.videoHeight, 600), scale = high / video.videoHeight, wide = Math.round(video.videoWidth * scale);
    const canvas = new OffscreenCanvas(wide, high), context = canvas.getContext("2d", { willReadFrequently: true });
    const grey = new Uint8Array(wide * high);
    for (let turn = 0; ; turn += 1) {
      signal.throwIfAborted();
      if (turn % 2 && scale < 1) context.drawImage(video, (video.videoWidth - wide) / 2, (video.videoHeight - high) / 2, wide, high, 0, 0, wide, high);
      else context.drawImage(video, 0, 0, wide, high);
      const { data } = context.getImageData(0, 0, wide, high);
      for (let i = 0; i < grey.length; i += 1) grey[i] = (data[4 * i] * 77 + data[4 * i + 1] * 150 + data[4 * i + 2] * 29) >> 8;
      let text = null;
      try { text = new TextDecoder().decode(call(1, new Uint8Array([wide >> 8, wide & 255]), grey)); } catch { /* None in this one. */ }
      const used = text && use(text);
      if (used) return used;
      await new Promise((resolve) => setTimeout(resolve, 120));
    }
  } finally {
    stream.getTracks().forEach((track) => track.stop());
  }
}
