#!/usr/bin/env python3
"""Turn the profile counters of a BPF program into an llvm-profdata text profile.

Usage: bpf_profdata.py OBJECT MAP_DUMP_JSON OUTPUT_PROFTEXT

OBJECT is the BPF object that was loaded (little-endian, after any
`bpftool gen object`). MAP_DUMP_JSON is the output of
`bpftool -j map dump ...` for the map libbpf created from the object's
.bss.prf_cnts section. Each profile data record in __llvm_prf_data gives a
function's name hash, structural hash and number of counters, and its
CounterPtr holds the address of the function's counters through a relocation
against the counter symbol. The symbol's value is the counters' offset in
.bss.prf_cnts, and so in the map value.
"""

import hashlib
import json
import struct
import sys
import zlib

# Raw profile version 11, 64-bit target.
DATA_RECORD_SIZE = 72
NAME_REF, FUNC_HASH, COUNTER_PTR, NUM_COUNTERS = 0, 8, 16, 56


def read_elf(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        sys.exit(f"{path}: expected a 64-bit little-endian ELF object")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(shnum):
        name, typ, _, _, off, size, link, info, _, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + i * shentsize)
        sections.append(dict(name=name, type=typ, off=off, size=size,
                             link=link, info=info, entsize=entsize))
    strtab = sections[shstrndx]
    for s in sections:
        end = data.index(b"\0", strtab["off"] + s["name"])
        s["name"] = data[strtab["off"] + s["name"]:end].decode()
        s["data"] = data[s["off"]:s["off"] + s["size"]] if s["type"] != 8 else b""
    return sections


def section(sections, name):
    for i, s in enumerate(sections):
        if s["name"] == name:
            return i, s
    sys.exit(f"no {name} section")


def uleb128(buf, pos):
    result = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return result, pos


def read_names(buf):
    """Map the MD5-based NameRef of each name in __llvm_prf_names to the name."""
    names = {}
    pos = 0
    while pos < len(buf):
        size, pos = uleb128(buf, pos)
        zsize, pos = uleb128(buf, pos)
        if zsize:
            chunk = zlib.decompress(buf[pos:pos + zsize])
            pos += zsize
        else:
            chunk = buf[pos:pos + size]
            pos += size
        for name in chunk.split(b"\x01"):
            ref, = struct.unpack("<Q", hashlib.md5(name).digest()[:8])
            names[ref] = name.decode()
        while pos < len(buf) and buf[pos] == 0:  # padding
            pos += 1
    return names


def main(obj, dump, out):
    sections = read_elf(obj)
    cnts_index, _ = section(sections, ".bss.prf_cnts")
    data_index, prf_data = section(sections, "__llvm_prf_data")
    _, prf_names = section(sections, "__llvm_prf_names")
    names = read_names(prf_names["data"])

    # CounterPtr: the in-place addend plus the value of the relocation's
    # symbol, which must be defined in the counter section.
    rel = next(s for s in sections if s["type"] == 9 and s["info"] == data_index)
    symtab = sections[rel["link"]]
    counter_ptr = {}
    for i in range(0, rel["size"], 16):
        offset, info = struct.unpack_from("<QQ", rel["data"], i)
        sym = info >> 32
        _, _, _, shndx, value, _ = struct.unpack_from(
            "<IBBHQQ", symtab["data"], sym * 24)
        if offset % DATA_RECORD_SIZE == COUNTER_PTR:
            if shndx != cnts_index:
                sys.exit(f"CounterPtr at {offset:#x} not in .bss.prf_cnts")
            counter_ptr[offset - COUNTER_PTR] = value

    entries = json.load(open(dump))
    counters = bytes(int(b, 16) for b in entries[0]["value"])

    with open(out, "w") as f:
        for rec in range(0, prf_data["size"], DATA_RECORD_SIZE):
            d = prf_data["data"]
            name_ref, func_hash, addend = struct.unpack_from("<QQQ", d, rec)
            num, = struct.unpack_from("<I", d, rec + NUM_COUNTERS)
            start = counter_ptr[rec] + addend
            values = struct.unpack_from(f"<{num}Q", counters, start)
            f.write(f"{names[name_ref]}\n# Func Hash:\n{func_hash}\n"
                    f"# Num Counters:\n{num}\n# Counter Values:\n")
            f.write("".join(f"{v}\n" for v in values) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
