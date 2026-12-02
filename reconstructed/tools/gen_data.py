# tools/gen_data.py — extracts the crypto tables this build uses from unpacked.exe
# and emits src/vm_data.c/.h. Run from the vidar root:
#     python reconstructed/tools/gen_data.py
import os

import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(ROOT, "unpacked.exe")
OUT = os.path.join(ROOT, "reconstructed", "src")

pe = pefile.PE(EXE)
BASE = pe.OPTIONAL_HEADER.ImageBase


def g(va, n):
    return pe.get_data(va - BASE, n)


def arr(name, data, width=12):
    lines = []
    for i in range(0, len(data), width):
        lines.append("    " + ", ".join("0x%02X" % b for b in data[i:i + width]) + ",")
    return "const unsigned char %s[%d] = {\n%s\n};\n" % (name, len(data), "\n".join(lines))


def arr2d(name, rows, width=24):
    body = []
    for row in rows:
        body.append("  {")
        for i in range(0, len(row), width):
            body.append("    " + ", ".join("0x%02X" % b for b in row[i:i + width]) + ",")
        body.append("  },")
    return ("const unsigned char %s[%d][%d] = {\n%s\n};\n"
            % (name, len(rows), len(rows[0]), "\n".join(body)))


boxes = [("g_box_a", g(0x142333420, 256)),
         ("g_box_b", g(0x142333520, 256)),
         ("g_box_c", g(0x1423336E0, 256))]
BLOB_ADDRS = [0x142333950, 0x142333BC0, 0x142333E40, 0x1423340B0,
              0x142334320, 0x142334590, 0x142334800, 0x142334A70]
blobs = [g(a, 615) for a in BLOB_ADDRS]

venc1 = g(0x142337B18, 12)
vsalt1 = g(0x142337B28, 8)
venc2 = g(0x142336AA8, 8)
vsalt2 = g(0x142336AB0, 8)

hdr = """#pragma once

#define VM_BLOB_LEN 615
#define VM_KEY_LEN 32

extern const unsigned char g_box_a[256];
extern const unsigned char g_box_b[256];
extern const unsigned char g_box_c[256];
extern const unsigned char g_vm_blobs[8][VM_BLOB_LEN];
extern const unsigned char g_verify_ct_1[12];
extern const unsigned char g_verify_salt_1[8];
extern const unsigned char g_verify_ct_2[8];
extern const unsigned char g_verify_salt_2[8];
"""

src = ['#include "vm_data.h"', ""]
for name, data in boxes:
    src.append(arr(name, data))
src.append(arr2d("g_vm_blobs", blobs))
src.append(arr("g_verify_ct_1", venc1))
src.append(arr("g_verify_salt_1", vsalt1))
src.append(arr("g_verify_ct_2", venc2))
src.append(arr("g_verify_salt_2", vsalt2))

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "vm_data.h"), "w", encoding="utf-8", newline="\n") as f:
    f.write(hdr)
with open(os.path.join(OUT, "vm_data.c"), "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(src))
print("wrote vm_data.h/.c:", 8 * 615, "blob bytes,", 3 * 256, "sbox bytes")
