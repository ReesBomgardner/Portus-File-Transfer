#!/usr/bin/env python3
"""Writes inputs for the two decoders to stdout: every frame in section 11 of the
specification, then mutations of them and of hand-made frames. Deterministic for a given seed.

    generate.py SPEC COUNT [SEED]
"""
import random, re, struct, sys, unicodedata

def spec_frames(path):
    doc = open(path, encoding="utf-8").read()
    section = doc[doc.index("## 11. Examples"):doc.index("## 12.")]
    frames, current, inside = [], None, False
    for line in section.splitlines():
        if line.startswith("```"):
            inside = not inside
            if not inside and current is not None:
                frames.append(current); current = None
            continue
        if not inside:
            continue
        if line[:2] in ("C ", "S "):
            if current is not None:
                frames.append(current)
            current = (line[0], bytes.fromhex(line[2:].replace(" ", "")))
        elif current is not None:
            current = (current[0], current[1] + bytes.fromhex(line.replace(" ", "")))
    return frames

def name(s):
    b = s if isinstance(s, bytes) else s.encode()
    return struct.pack(">H", len(b)) + b

def frame(t, payload=b""):
    return bytes([t]) + struct.pack(">I", len(payload)) + payload

NAMES = ["a.txt", "files", "", "r\u00e9sum\u00e9.pdf", "e\u0301.txt", ".hidden", "a/b", "a\\b", "x" * 255, "x" * 256,
         "a\nb", "a\u202eb", "a\u2066b", "a\u2028b", "\U0001F600", "\ufb01", "a\u0000b", "\u1e9b\u0323", "\u212b",
         b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xff", b"\xe2\x82", "x" * 1024, "x" * 1025, "\u0344", "A\u030a", "a\u200bb", "a\u2060b", "\ufeffa", "a\u200db", "a\u200cb", "a\u200eb",
         "Shows/a.txt", "a//b", "/a", "a/", "a/../b", "x/" * 33 + "x", "x" * 4096, "x" * 4097]

def handmade(r):
    n = lambda: name(r.choice(NAMES))
    u64 = lambda: struct.pack(">Q", r.choice([0, 1, 6, 2**32, 2**63 - 1, 2**63, 2**64 - 1, r.getrandbits(64)]))
    u16 = lambda: struct.pack(">H", r.choice([0, 1, 2, 255, 256, 65535]))
    u8 = lambda: bytes([r.choice([0, 1, 2, 3, 4, 5, 255])])
    kind = r.randrange(18)
    role = r.choice("CS")
    if kind == 0: return role, frame(0x10, r.choice([b"PRTS", b"PRTX", b"PRT"]) + u16() + u16() + r.choice([b"", b"\x00", b"junk"]))
    if kind == 1: return role, frame(0x11, u16() + u16() + u16() + u64())
    if kind == 2: return role, frame(0x12, u16() + u8())
    if kind == 3: return role, frame(r.choice([0x13, 0x14, 0x15, 0x20]), r.choice([b"", b"\x00"]))
    if kind == 4:
        c = r.randrange(4)
        return role, frame(0x21, struct.pack(">H", r.choice([c, c, c + 1])) + b"".join(n() + u8() + u64() + u64() for _ in range(c)))
    if kind == 5: return role, frame(0x22, n() + n() + n() + u16())
    if kind == 6:
        c = r.randrange(4)
        return role, frame(0x23, u8() + struct.pack(">H", r.choice([c, c, c + 1])) + b"".join(n() + u8() + u64() + u64() for _ in range(c)))
    if kind == 7: return role, frame(r.choice([0x24, 0x24, 0x26]), n() + n() + r.choice([b"", u8()]))
    if kind == 8: return role, frame(0x25, n() + n() + n() + u8())
    if kind == 9: return role, frame(0x30, n() + n() + u64())
    if kind == 10: return role, frame(0x31, u64() + u64())
    if kind == 11: return role, frame(0x32, n() + n() + u64() + u8())
    if kind == 12: return role, frame(0x33, u64())
    if kind == 13: return role, frame(0x34, bytes(r.choice([0, 1, 7, 65536])))
    if kind == 14: return role, frame(0x35, bytes(r.choice([31, 32, 33])))
    if kind == 15: return role, bytes([r.randrange(256)]) + struct.pack(">I", r.choice([0, 1, 8, 65536, 65537, 2**31, 2**32 - 1]))
    if kind == 16: return role, bytes(r.randrange(256) for _ in range(r.randrange(12)))
    return "N", (lambda v: v if isinstance(v, bytes) else v.encode())(r.choice(NAMES))

def mutate(r, data):
    b = bytearray(data)
    for _ in range(r.choice([1, 1, 1, 2, 3])):
        op = r.randrange(7)
        if op == 0 and b: b[r.randrange(len(b))] ^= 1 << r.randrange(8)
        elif op == 1 and b: b[r.randrange(len(b))] = r.randrange(256)
        elif op == 2 and b: del b[r.randrange(len(b)):]
        elif op == 3: b += bytes(r.randrange(256) for _ in range(r.randrange(1, 4)))
        elif op == 4 and b: del b[r.randrange(len(b))]
        elif op == 5 and len(b) >= 5: b[1:5] = struct.pack(">I", max(0, len(b) - 5 + r.choice([-1, 0, 1])))
        elif op == 6 and b: b.insert(r.randrange(len(b)), r.randrange(256))
    return bytes(b)

def main():
    spec, count = sys.argv[1], int(sys.argv[2])
    r = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    seeds = spec_frames(spec)
    out = sys.stdout
    for role, data in seeds:
        out.write(f"{role} {data.hex()}\n")
    for _ in range(count):
        role, data = r.choice(seeds) if r.random() < 0.3 else handmade(r)
        if r.random() < 0.6:
            data = mutate(r, data)
        if role != "N" and r.random() < 0.1:
            role = "S" if role == "C" else "C"
        if r.random() < 0.05:
            role = "N"
        out.write(f"{role} {data.hex()}\n")

main()
