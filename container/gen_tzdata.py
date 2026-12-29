#!/usr/bin/env python3
"""Generate Android-compatible /system/usr/share/zoneinfo/tzdata from Linux /usr/share/zoneinfo."""
import os
import struct

SRC = "/usr/share/zoneinfo"
OUT = "/system/usr/share/zoneinfo/tzdata"

os.makedirs(os.path.dirname(OUT), exist_ok=True)
entries = []
for root, dirs, files in os.walk(SRC):
    dirs[:] = sorted(d for d in dirs if d not in ("posix", "right"))
    for fname in sorted(files):
        if fname.endswith((".tab", ".list", ".zi")) or fname in (
            "leapseconds",
            "tzdata.zi",
            "leap-seconds.list",
            "+VERSION",
        ):
            continue
        path = os.path.join(root, fname)
        if not os.path.isfile(path):
            continue
        rel = os.path.relpath(path, SRC)
        with open(path, "rb") as fp:
            data = fp.read()
        if data[:4] == b"TZif" and len(rel) < 40:
            entries.append((rel, data))

header_size = 24
index_size = len(entries) * 52
data_offset = header_size + index_size
buf = bytearray()
index = bytearray()
for name, data in entries:
    index += name.encode("ascii").ljust(40, b"\x00") + struct.pack(">III", len(buf), len(data), 0)
    buf += data
ztab_offset = data_offset + len(buf)
header = b"tzdata2024a\x00" + struct.pack(">III", header_size, data_offset, ztab_offset)
with open(OUT, "wb") as fp:
    fp.write(header + index + buf)
print(f"Generated {OUT}: {len(entries)} zones, {len(header) + len(index) + len(buf)} bytes")
