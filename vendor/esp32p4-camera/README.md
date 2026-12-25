# esp32p4-camera

The ESP32-P4's camera port (MIPI CSI), picture processor and H.264 encoder, and the OV5647
sensor. `esp-hal` 1.3 has a driver for none of them. For silicon v3.0 and later, which is in
the ESP32-P4NRW16X and NRW32X.

**It has never run on a chip.** What needs no chip is tested on a computer (`cargo test`):
ffmpeg decodes pictures that begin with the headers made here, the rate control keeps to its
rate, and the sensor is told what Espressif's driver tells it.

## Where it comes from

Apache-2.0, as what it is derived from (Copyright Espressif Systems (Shanghai) CO LTD), written
anew in Rust:

| Here | From |
|---|---|
| `h264.rs`, `nal.rs`, `rate.rs` | [esp-h264-component](https://github.com/espressif/esp-h264-component): `esp_h264_enc_single_hw.c`, `h264_hal.c`, `h264_dma_hal.c`, `h264_nal.c`, `h264_rc.c` |
| `csi.rs` | [esp-idf](https://github.com/espressif/esp-idf): `esp_cam_ctlr_csi.c`, `mipi_csi_hal.c`, `dw_gdma_ll.h` |
| `isp.rs` | esp-idf: `isp_core.c`, `isp_gamma.c`, `isp_ll.h` |
| `ov5647.rs` | [esp-video-components](https://github.com/espressif/esp-video-components): the driver of the OV5647 |

What is different: one stream, no B-frames (the chip has none), pictures of the sizes that the
sensor makes, and no waiting without an end: hardware that does not answer in time is a fault,
and the caller starts again.

## Use

```rust
let mut camera = csi::Camera::new(ov5647::Mode::FullHd)?;
let mut encoder = h264::Encoder::new((1920, 1080), 28, 4_000_000)?;
ov5647::start(&mut bus, ov5647::Mode::FullHd)?; // over I2C
camera.start()?;
ov5647::send(&mut bus, true)?;
loop {
    let picture = camera.next().await;
    let film = encoder.encode(&picture, false).await?; // H.264 with start codes
}
```

Three pictures of memory are taken in external RAM, 3 MB each at 1080p, with one more in the
encoder, and 160 kB of internal memory. One core only: making memory agree with the cache is
not locked against the other one.

In `firmware`, `src/sensor.rs` uses it; the product is `products/camera`.
