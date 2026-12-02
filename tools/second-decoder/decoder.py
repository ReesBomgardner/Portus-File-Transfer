#!/usr/bin/env python3
"""Stateless decoder for the Portus protocol, written from protocol.md alone.

stdin lines:  "C <hex>" / "S <hex>" (one frame sent by client / server), "N <hex>" (file name bytes).
stdout: one line per non-blank input line. See README.md for the readings chosen.
"""
import sys
import unicodedata

MAX_PAYLOAD = 65536
U63 = (1 << 63) - 1
MAX_NAME_SYNTAX = 1024
MAX_PATH_SYNTAX = 4096
MAX_NAME_BYTES = 255  # announced value assumed for N lines

# type -> (name, senders)
TYPES = {
    0x10: ("HELLO", "C"), 0x11: ("HELLO_OK", "S"), 0x12: ("ERROR", "S"),
    0x13: ("PING", "C"), 0x14: ("PONG", "S"), 0x15: ("OK", "S"),
    0x20: ("LIST_SHARES", "C"), 0x21: ("SHARES", "S"), 0x22: ("LIST", "C"),
    0x23: ("LIST_PAGE", "S"), 0x24: ("DELETE", "C"), 0x25: ("RENAME", "C"), 0x26: ("MKDIR", "C"),
    0x30: ("DOWNLOAD", "C"), 0x31: ("DOWNLOAD_OK", "S"), 0x32: ("UPLOAD", "C"),
    0x33: ("UPLOAD_OK", "S"), 0x34: ("DATA", "CS"), 0x35: ("END", "CS"),
}


class Malformed(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.d = data
        self.p = 0

    def take(self, n):
        if len(self.d) - self.p < n:
            raise Malformed("short payload")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return int.from_bytes(self.take(2), "big")

    def u64(self):
        v = int.from_bytes(self.take(8), "big")
        if v > U63:
            raise Malformed("u64 above 2^63-1")
        return v

    def i64(self):
        return int.from_bytes(self.take(8), "big", signed=True)

    def name(self, allow_empty=False):
        n = self.u16()
        if n > MAX_NAME_SYNTAX:
            raise Malformed("name longer than 1024")
        if n == 0 and not allow_empty:
            raise Malformed("empty name")
        b = self.take(n)
        check_utf8(b)
        return b.hex()

    def path(self, allow_empty=False):
        n = self.u16()
        if n > MAX_PATH_SYNTAX:
            raise Malformed("path longer than 4096")
        if n == 0 and not allow_empty:
            raise Malformed("empty path")
        b = self.take(n)
        check_utf8(b)
        return b.hex()

    def bit(self):
        v = self.u8()
        if v > 1:
            raise Malformed("flag not 0/1")
        return v

    def end(self):
        if self.p != len(self.d):
            raise Malformed("trailing bytes")


def check_utf8(b):
    try:
        return b.decode("utf-8", "strict")  # rejects overlongs, surrogates, > U+10FFFF
    except UnicodeDecodeError:
        raise Malformed("bad UTF-8")


def decode_payload(name, pl):
    r = Reader(pl)
    f = []
    if name == "HELLO":
        r.take(4)  # magic, already checked
        mn, mx = r.u16(), r.u16()
        if mn > mx:
            raise Malformed("min > max")
        return ["min=%d" % mn, "max=%d" % mx]  # bytes after max_version ignored
    if name == "HELLO_OK":
        f = ["version=%d" % r.u16(), "max_name_bytes=%d" % r.u16(),
             "idle_timeout_s=%d" % r.u16(), "max_file_size=%d" % r.u64()]
    elif name == "ERROR":
        f = ["code=%d" % r.u16(), "fatal=%d" % r.bit()]
    elif name in ("PING", "PONG", "OK", "LIST_SHARES"):
        pass
    elif name == "SHARES":
        c = r.u16()
        f = ["count=%d" % c]
        for _ in range(c):
            nm = r.name()
            acc = r.u8()
            if acc not in (1, 2):
                raise Malformed("access")
            f.append("[name=%s access=%d capacity=%d used=%d]" % (nm, acc, r.u64(), r.u64()))
    elif name == "LIST":
        f = ["share=%s" % r.name(), "folder=%s" % r.path(allow_empty=True),
             "after=%s" % r.name(allow_empty=True), "limit=%d" % r.u16()]
    elif name == "LIST_PAGE":
        more = r.bit()
        c = r.u16()
        f = ["more=%d" % more, "count=%d" % c]
        for _ in range(c):
            nm = r.name()
            kind = r.u8()
            if kind not in (1, 2):
                raise Malformed("kind")
            f.append("[name=%s kind=%d size=%d mtime=%d]" % (nm, kind, r.u64(), r.i64()))
    elif name == "DELETE":
        f = ["share=%s" % r.name(), "name=%s" % r.path()]
        fl = r.u8()
        if fl & ~0x04:
            raise Malformed("undefined flag bits")
        f.append("flags=%d" % fl)
    elif name == "MKDIR":
        f = ["share=%s" % r.name(), "path=%s" % r.path()]
    elif name == "RENAME":
        f = ["share=%s" % r.name(), "from=%s" % r.path(), "to=%s" % r.path()]
        fl = r.u8()
        if fl & ~0x01:
            raise Malformed("undefined flag bits")
        f.append("flags=%d" % fl)
    elif name == "DOWNLOAD":
        f = ["share=%s" % r.name(), "name=%s" % r.path(), "offset=%d" % r.u64()]
    elif name == "DOWNLOAD_OK":
        f = ["size=%d" % r.u64(), "mtime=%d" % r.i64()]
    elif name == "UPLOAD":
        f = ["share=%s" % r.name(), "name=%s" % r.path(), "size=%d" % r.u64()]
        fl = r.u8()
        if fl & ~0x03:
            raise Malformed("undefined flag bits")
        f.append("flags=%d" % fl)
    elif name == "UPLOAD_OK":
        f = ["offset=%d" % r.u64()]
    elif name == "DATA":
        if len(pl) < 1:
            raise Malformed("empty DATA")
        return ["len=%d" % len(pl)]
    elif name == "END":
        f = ["sha256=%s" % r.take(32).hex()]
    r.end()
    return f


def decode_frame(sender, buf):
    if len(buf) < 5:
        return "INCOMPLETE"
    typ = buf[0]
    length = int.from_bytes(buf[1:5], "big")
    # Stateless: a client HELLO is read as the first frame (AWAIT_HELLO), every other frame as
    # arriving in READY. 6.1 rule 2 comes before every rule of section 4: a HELLO header with
    # length outside 8..MAX_PAYLOAD is closed silently, from the header alone.
    if sender == "C" and typ == 0x10 and (length < 8 or length > MAX_PAYLOAD):
        return "CLOSE"
    # 4 rule 5, binding both directions (rule 6): length, then type, from the header alone.
    if length > MAX_PAYLOAD:
        return "ERR FRAME_TOO_LARGE"
    if typ not in TYPES or sender not in TYPES[typ][1]:
        return "ERR UNEXPECTED_FRAME"
    name = TYPES[typ][0]
    if len(buf) < 5 + length:
        return "INCOMPLETE"
    if len(buf) > 5 + length:
        return "EXTRA"
    pl = buf[5:]
    # 6.1 rule 2 has the magic checked as soon as its 4 bytes arrive; this tool's line format
    # reports INCOMPLETE/EXTRA first, so the magic is looked at only on a whole frame.
    if name == "HELLO" and pl[:4] != b"PRTS":
        return "CLOSE"
    try:
        fields = decode_payload(name, pl)
    except Malformed:
        return "ERR MALFORMED_FRAME"
    return " ".join(["OK", name] + fields)


def forbidden_cp(cp):
    # 5.1 rule 5 ("exactly these code points") and rule 6 ('/' and '\\').
    # Allowed on purpose: U+200C, U+200D, U+200E, U+200F, U+061C and every other format character.
    return (cp <= 0x1F or 0x7F <= cp <= 0x9F or cp in (0x2028, 0x2029)
            or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069
            or cp in (0x200B, 0x2060, 0xFEFF)
            or cp in (0x2F, 0x5C))


def decode_name(raw):
    if len(raw) == 0 or len(raw) > MAX_NAME_SYNTAX:
        return "ERR MALFORMED_FRAME"
    try:
        s = check_utf8(raw)
    except Malformed:
        return "ERR MALFORMED_FRAME"
    s = unicodedata.normalize("NFC", s)
    out = s.encode("utf-8")
    if len(out) > MAX_NAME_BYTES:
        return "ERR INVALID_NAME"
    if any(forbidden_cp(ord(ch)) for ch in s):
        return "ERR INVALID_NAME"
    if s.startswith("."):
        return "ERR INVALID_NAME"
    return "NAME " + out.hex()


def process(line):
    parts = line.split()
    kind = parts[0]
    hx = parts[1] if len(parts) > 1 else ""
    if kind not in ("C", "S", "N") or len(parts) > 2:
        return "BADLINE"
    try:
        buf = bytes.fromhex(hx)
    except ValueError:
        return "BADLINE"
    if kind == "N":
        return decode_name(buf)
    return decode_frame(kind, buf)


def main():
    out = []
    for line in sys.stdin:
        if not line.strip():
            continue
        out.append(process(line))
    sys.stdout.write("".join(o + "\n" for o in out))


if __name__ == "__main__":
    main()
