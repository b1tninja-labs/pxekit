#!/usr/bin/env python3
"""Wrap the flat image from nbp.c into a PE32+ EFI application, byte-reproducibly.

usage: build.py FLAT.bin ENTRY_OFFSET OUT.efi
FLAT.bin is linked at address 0, so ENTRY_OFFSET is the offset of efi_main in it.
"""
import struct
import sys

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def up(n, a):
    return (n + a - 1) // a * a


flat = open(sys.argv[1], "rb").read()
entry = int(sys.argv[2], 16)
out = sys.argv[3]

text_rva = SECT_ALIGN
text_vsize = len(flat)
text_raw = up(len(flat), FILE_ALIGN)
text_off = FILE_ALIGN
# One .reloc block with no effective entries (type 0 = ABSOLUTE, padding): the
# image is position independent; the section only keeps loaders that insist on a
# base relocation directory happy.
reloc = struct.pack("<IIHH", text_rva, 12, 0, 0)
reloc_rva = up(text_rva + text_vsize, SECT_ALIGN)
reloc_off = text_off + text_raw
reloc_raw = FILE_ALIGN
size_of_image = up(reloc_rva + len(reloc), SECT_ALIGN)

dos = bytearray(0x80)
dos[0:2] = b"MZ"
struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew

coff = struct.pack(
    "<HHIIIHH",
    0x8664,  # Machine: x86-64
    2,  # NumberOfSections
    0,  # TimeDateStamp: zero for reproducibility
    0,
    0,
    0xF0,  # SizeOfOptionalHeader
    0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
)
opt = struct.pack(
    "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
    0x20B,  # PE32+
    0,
    0,
    text_raw,  # SizeOfCode
    reloc_raw,  # SizeOfInitializedData
    0,  # SizeOfUninitializedData
    text_rva + entry,  # AddressOfEntryPoint
    text_rva,  # BaseOfCode
    0,  # ImageBase
    SECT_ALIGN,
    FILE_ALIGN,
    0, 0,  # OS version
    0, 0,  # image version
    0, 0,  # subsystem version
    0,  # Win32VersionValue
    size_of_image,
    FILE_ALIGN,  # SizeOfHeaders
    0,  # CheckSum (not required)
    10,  # Subsystem: EFI application
    0,  # DllCharacteristics
    0x100000,
    0x1000,
    0x100000,
    0x1000,
    0,  # LoaderFlags
    16,  # NumberOfRvaAndSizes
)
dirs = bytearray(16 * 8)
struct.pack_into("<II", dirs, 5 * 8, reloc_rva, len(reloc))  # base relocation
opt += bytes(dirs)
assert len(opt) == 0xF0, len(opt)


def section(name, vsize, rva, raw, off, flags):
    return struct.pack("<8sIIIIIIHHI", name, vsize, rva, raw, off, 0, 0, 0, 0, flags)


sections = section(
    b".text", text_vsize, text_rva, text_raw, text_off, 0x60000020 | 0x40  # code, init data, R, X
)
sections += section(
    b".reloc", len(reloc), reloc_rva, reloc_raw, reloc_off, 0x42000040  # init data, discardable, R
)

hdr = bytes(dos) + b"PE\0\0" + coff + opt + sections
hdr = hdr.ljust(FILE_ALIGN, b"\0")
img = hdr + flat.ljust(text_raw, b"\0") + reloc.ljust(reloc_raw, b"\0")
open(out, "wb").write(img)
