#!/usr/bin/env python3
"""Checks that a firmware image fits an app slot of the partition tables.

    firmware/check-size.py <elf> <partitions.csv> [<least stack, kB>]

The image espflash writes holds every loaded segment of the ELF file, plus
a header for each; this adds them up (with 4 kB to spare for headers and
padding) and compares with the smallest app slot in the table.

The stack is the RAM the linker had left over (the section `.stack`). Given
a least size for it, this checks that too.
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

shoff, = struct.unpack_from("<I", data, 32)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 46)
sections = [struct.unpack_from("<IIIIII", data, shoff + i * shentsize) for i in range(shnum)]
names = sections[shstrndx][4]
for name, _, _, _, _, size in sections:
    start = names + name
    label = data[start:data.index(b"\0", start)].decode()
    if label in (".data", ".data.wifi", ".bss", ".noinit", ".dram2_uninit", ".rwtext", ".rwtext.wifi", ".stack"):
        print(f"{label:14} {size / 1024:6.1f} kB")
    if label == ".stack":
        stack = size
if len(sys.argv) > 3 and stack < int(sys.argv[3]) * 1024:
    sys.exit(f"{elf} leaves {stack / 1024:.1f} kB of stack; it needs {sys.argv[3]} kB")
