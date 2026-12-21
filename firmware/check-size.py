#!/usr/bin/env python3
"""Checks that a firmware image fits an app slot of the partition tables.

    firmware/check-size.py <elf> <partitions.csv>

The image espflash writes holds every loaded segment of the ELF file, plus
a header for each; this adds them up (with 4 kB to spare for headers and
padding) and compares with the smallest app slot in the table.
"""

import struct
import sys

elf, table = sys.argv[1], sys.argv[2]
data = open(elf, "rb").read()
assert data[:4] == b"\x7fELF" and data[4] == 1, "a 32-bit ELF file"
phoff, = struct.unpack_from("<I", data, 28)
phentsize, phnum = struct.unpack_from("<HH", data, 42)
loaded = 0
for i in range(phnum):
    kind, _, _, _, filesz = struct.unpack_from("<IIIII", data, phoff + i * phentsize)
    if kind == 1:  # PT_LOAD
        loaded += filesz
image = loaded + 4096

slots = []
for line in open(table):
    if line.strip() and not line.startswith("#"):
        row = [field.strip() for field in line.split(",")]
        if row[1] == "app":
            slots.append(int(row[4], 0))
slot = min(slots)
print(f"image about {image / 1024:.0f} kB; app slot {slot / 1024:.0f} kB; "
      f"{100 * image / slot:.0f}% used")
if image > slot:
    sys.exit(f"{elf} does not fit {table}")
