#!/usr/bin/env python3
"""Lists the functions with the largest stack frames in a build for the
classic ESP32.

    firmware/check-frames.py firmware/target/xtensa-esp32-none-elf/release/hs-firmware

An Xtensa function starts with an `entry` instruction that says how much
stack it takes; this reads them out of the image. Adding up the frames from
`main` down to the deepest call says how much stack a job needs.
"""

import struct
import sys

data = open(sys.argv[1], "rb").read()
assert struct.unpack_from("<H", data, 18) == (94,), "a build for an Xtensa chip"
shoff, = struct.unpack_from("<I", data, 32)
shentsize, shnum = struct.unpack_from("<HH", data, 46)
sections = [struct.unpack_from("<IIIIIIIIII", data, shoff + i * shentsize) for i in range(shnum)]
symbols = next(section for section in sections if section[1] == 2)  # SHT_SYMTAB
strings = sections[symbols[6]][4]
frames = {}
for i in range(symbols[5] // 16):
    name, value, _, info, _, index = struct.unpack_from("<IIIBBH", data, symbols[4] + 16 * i)
    if info & 15 != 2 or not 0 < index < shnum or sections[index][1] != 1:
        continue  # not a function with code in the image
    at = sections[index][4] + value - sections[index][3]
    word = int.from_bytes(data[at:at + 3], "little")
    if word & 0xff == 0x36:  # entry a1, frame
        start = strings + name
        frames[value] = ((word >> 12) * 8, data[start:data.index(b"\0", start)].decode())
for frame, name in sorted(frames.values(), reverse=True)[:40]:
    print(f"{frame:6} {name}")
