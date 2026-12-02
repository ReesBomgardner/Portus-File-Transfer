#!/usr/bin/env python3
"""Self-test for server.py.  Its client code is written from protocol.md, not from server.py.

    python3 test_server.py            run everything
    python3 test_server.py -v         also show each server's VIOLATION / NOTE lines
"""

import datetime
import hashlib
import os
import select
import shutil
import stat
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata

try:
    import ssl
except ImportError:
    ssl = None

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "server.py")
VERBOSE = "-v" in sys.argv[1:]

OVERWRITE, RESUME, RECURSIVE = 1, 2, 4
E = dict(MALFORMED_FRAME=1, FRAME_TOO_LARGE=2, UNEXPECTED_FRAME=3, UNSUPPORTED_VERSION=4,
         TOO_MANY_CONNECTIONS=5, TIMEOUT=6, INTERNAL_ERROR=7, ACCESS_REVOKED=8,
         ACCESS_DENIED=0x100, READ_ONLY=0x101, NOT_FOUND=0x102, INVALID_NAME=0x103,
         ALREADY_EXISTS=0x104, NAME_UNAVAILABLE=0x105, BUSY=0x106, FILE_TOO_LARGE=0x107,
         QUOTA_EXCEEDED=0x108, INVALID_OFFSET=0x109, HASH_MISMATCH=0x10A, STORAGE_ERROR=0x10B,
         FOLDER_NOT_EMPTY=0x10C, INVALID_MOVE=0x10D)
ENAME = dict((v, k) for k, v in E.items())


def hx(text):
    return bytes.fromhex(text.replace(" ", "").replace("\n", ""))


SPEC = os.path.join(HERE, "..", "..", "docs", "protocol.md")


def section_11():
    """The text of section 11 of the specification: the one copy of the example bytes, which the
    Java tests read too. Nothing here repeats them."""
    with open(SPEC, encoding="utf-8") as fh:
        doc = fh.read()
    return doc[doc.index("## 11. Examples"):doc.index("## 12.")]


def example_frames():
    """Every C and S frame in the code blocks of section 11, in order, as (side, bytes)."""
    frames, current, block = [], None, False
    for line in section_11().splitlines():
        if line.startswith("```"):
            block = not block
            if not block and current:
                frames.append((current[0], hx(current[1])))
                current = None
            continue
        if not block:
            continue
        if line.startswith(("C ", "S ")):
            if current:
                frames.append((current[0], hx(current[1])))
            current = [line[0], line[2:]]
        elif current:
            current[1] += line
    return frames


class Examples:
    """Section 11's frames, taken by side, frame type and occurrence; at the end, every one must
    have been taken, so an example added to the specification is an example tested here."""

    def __init__(self):
        self.frames = example_frames()
        self.taken = set()

    def __call__(self, side, ftype, nth=0):
        found = [i for i, (s, f) in enumerate(self.frames) if s == side and f[0] == ftype]
        if nth >= len(found):
            raise AssertionError("section 11 has no %s frame 0x%02x number %d" % (side, ftype, nth + 1))
        self.taken.add(found[nth])
        return self.frames[found[nth]][1]

    def all_taken(self):
        left = [i for i in range(len(self.frames)) if i not in self.taken]
        check(not left, "examples in section 11 that no test sends or expects: %r" % [self.frames[i][1].hex() for i in left])


def documented(text):
    """Bytes written in section 11 (its table of inputs a server must refuse): checked to be there
    as written, so the table and this test can't drift apart."""
    wanted = " ".join(text.split())
    check(wanted in " ".join(section_11().split()), "not in section 11 as written: " + wanted)
    return hx(text)


def frame(ftype, payload=b""):
    return struct.pack(">BI", ftype, len(payload)) + payload


def nm(text):
    raw = text if isinstance(text, bytes) else text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def printable(text):
    """Text safe for a terminal: an escape sequence in a failure once cleared the Windows console."""
    return "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in text)


def check(cond, message):
    if not cond:
        raise AssertionError(message)


def fcntl_module():
    """fcntl where it exists (not on Windows), else an object without F_SETPIPE_SZ."""
    try:
        import fcntl
        return fcntl
    except ImportError:
        return object()


def eq(got, want, what):
    if got != want:
        raise AssertionError("%s: got %r, want %r" % (what, got, want))


# --------------------------------------------------------------------------
# A server under test
# --------------------------------------------------------------------------

class Srv(object):
    def __init__(self, tmp, tag, extra, shares):
        self.record = os.path.join(tmp, tag + ".record")
        self.errpath = os.path.join(tmp, tag + ".stderr")
        self.errfile = open(self.errpath, "wb")
        self.seen = 0
        cmd = [sys.executable, SERVER, "--port", "0", "--record", self.record]
        for spec in shares:
            cmd += ["--share", spec]
        cmd += extra
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=self.errfile)
        if hasattr(fcntl_module(), "F_SETPIPE_SZ"):
            # Linux gives a pipe 64 KiB, Windows about 4 KiB: the smaller size here too, so a
            # harness that stops reading the server's output fails on Linux as it would on Windows.
            fcntl_module().fcntl(self.proc.stdout.fileno(), fcntl_module().F_SETPIPE_SZ, 4096)
        line = self.proc.stdout.readline().decode()
        if not line.startswith("LISTENING "):
            self.proc.kill()
            raise AssertionError("server did not start: %r / %s" % (line, open(self.errpath).read()))
        self.first_line = line
        self.port = int(line.split()[1])
        # The server writes each judgement to its output as well as to the record, holding a lock.
        # Unread, the pipe fills and every thread of the server waits on that lock (on Windows
        # first). So the output is read for as long as it runs.
        self.output = []
        self.reader = threading.Thread(target=self._read_output, daemon=True)
        self.reader.start()

    def _read_output(self):
        for raw in iter(self.proc.stdout.readline, b""):
            self.output.append(raw.decode("utf-8", "replace").rstrip("\n"))

    def log(self):
        with open(self.errpath, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def settle(self):
        """Wait until every connection the server opened has been closed by it."""
        deadline = time.time() + 10
        while time.time() < deadline:
            lines = self.log().splitlines()
            opened = sum(1 for l in lines if " open from " in l)
            closed = sum(1 for l in lines if l.endswith(" closed"))
            if opened - closed == LIVE.get(self.port, 0):
                return
            time.sleep(0.02)
        raise AssertionError("server still has open connections")

    def judgements(self):
        """VIOLATION and NOTE kinds recorded since the last call."""
        self.settle()
        with open(self.record, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        new, self.seen = lines[self.seen:], len(lines)
        if VERBOSE:
            for l in new:
                print("      " + l)
        v = sorted(l.split("kind=")[1].split()[0] for l in new if l.startswith("VIOLATION "))
        n = sorted(l.split("kind=")[1].split()[0] for l in new if l.startswith("NOTE "))
        check(all(l.startswith(("VIOLATION ", "NOTE ")) for l in new), "unexpected record line")
        return v, n

    def expect(self, violations=(), notes=()):
        v, n = self.judgements()
        eq(v, sorted(violations), "VIOLATION kinds")
        eq(n, sorted(notes), "NOTE kinds")

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        self.reader.join(5)
        self.proc.stdout.close()
        self.errfile.close()


# --------------------------------------------------------------------------
# A minimal client
# --------------------------------------------------------------------------

LIVE = {}
CLIENTS = []


class C(object):
    def __init__(self, port, hello=True, tls=None):
        self.port, self.is_tls, self.open = port, tls is not None, True
        LIVE[port] = LIVE.get(port, 0) + 1
        CLIENTS.append(self)
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if tls is not None:
            try:
                self.sock = tls.wrap_socket(self.sock, server_hostname="localhost")
            except Exception:
                self.close()
                raise
        self.hello_ok = None
        if hello:
            self.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)))
            t, p = self.recv()
            eq(t, 0x11, "answer to HELLO")
            self.hello_ok = struct.unpack(">HHHQ", p)

    def raw(self, data):
        self.sock.sendall(data)

    def read_n(self, n):
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                self.close()
                raise EOFError("end of stream after %d of %d bytes: %r" % (len(out), n, out))
            out += chunk
        return out

    def recv(self):
        ftype, length = struct.unpack(">BI", self.read_n(5))
        check(length <= 65536, "server frame too large")
        return ftype, self.read_n(length)

    def rest(self, half_close=True):
        """Everything up to end of stream.  Unless told otherwise the client first ends its own
        direction, which is what a client that is done (or has read a fatal ERROR) does."""
        if half_close and not self.is_tls:
            try:
                self.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        try:
            return self._rest()
        finally:
            self.close()

    def _rest(self):
        out = b""
        while True:
            try:
                chunk = self.sock.recv(65536)
            except (ConnectionError, OSError):
                break
            if not chunk:
                break
            out += chunk
        return out

    def req(self, ftype, payload=b""):
        self.raw(frame(ftype, payload))
        return self.recv()

    def expect_error(self, name, fatal, got=None):
        t, p = got if got is not None else self.recv()
        eq(t, 0x12, "frame type (wanted ERROR %s)" % name)
        code, f = struct.unpack(">HB", p)
        eq((ENAME.get(code, code), f), (name, fatal), "ERROR")
        if fatal:
            eq(self.rest(), b"", "bytes after a fatal ERROR")

    def close(self):
        if self.open:
            self.open = False
            LIVE[self.port] -= 1
        try:
            self.sock.close()
        except OSError:
            pass

    # operations -----------------------------------------------------------
    def list_page(self, share, after="", limit=0, folder=""):
        """Entries are (name, size, mtime, kind)."""
        t, p = self.req(0x22, nm(share) + nm(folder) + nm(after) + struct.pack(">H", limit))
        if t != 0x23:
            return t, p
        more, count = struct.unpack(">BH", p[:3])
        pos, out = 3, []
        for _ in range(count):
            ln = struct.unpack(">H", p[pos:pos + 2])[0]
            name = p[pos + 2:pos + 2 + ln]
            kind, size, mtime = struct.unpack(">BQq", p[pos + 2 + ln:pos + 19 + ln])
            check(kind in (1, 2), "kind %d" % kind)
            out.append((name, size, mtime, kind))
            pos += 19 + ln
        eq(pos, len(p), "LIST_PAGE length")
        return more, out

    def list_all(self, share, limit=0, folder=""):
        names, after, pages = [], b"", 0
        while True:
            more, entries = self.list_page(share, after, limit, folder)
            pages += 1
            names += [e[0] for e in entries]
            if not more:
                return names, pages
            after = entries[-1][0]

    def shares(self):
        t, p = self.req(0x20)
        eq(t, 0x21, "SHARES")
        count, pos, out = struct.unpack(">H", p[:2])[0], 2, []
        for _ in range(count):
            ln = struct.unpack(">H", p[pos:pos + 2])[0]
            name = p[pos + 2:pos + 2 + ln].decode()
            access, cap, used = struct.unpack(">BQQ", p[pos + 2 + ln:pos + 19 + ln])
            out.append((name, access, cap, used))
            pos += 19 + ln
        eq(pos, len(p), "SHARES length")
        return out

    def upload_start(self, share, name, size, flags=0):
        return self.req(0x32, nm(share) + nm(name) + struct.pack(">QB", size, flags))

    def upload(self, share, name, data, flags=0, digest=None):
        t, p = self.upload_start(share, name, len(data), flags)
        if t != 0x33:
            return t, p
        offset = struct.unpack(">Q", p)[0]
        self.send_data(data[offset:])
        return self.req(0x35, digest or hashlib.sha256(data).digest())

    def send_data(self, data):
        for i in range(0, len(data), 65536):
            self.raw(frame(0x34, data[i:i + 65536]))

    def download(self, share, name, offset=0):
        """Returns (size, mtime, bytes received, digest) or the ERROR frame."""
        t, p = self.req(0x30, nm(share) + nm(name) + struct.pack(">Q", offset))
        if t != 0x31:
            return t, p
        size, mtime = struct.unpack(">Qq", p)
        got = b""
        while True:
            t, p = self.recv()
            if t == 0x34:
                check(1 <= len(p), "empty DATA")
                got += p
            elif t == 0x35:
                eq(len(p), 32, "END length")
                return size, mtime, got, p
            else:
                raise AssertionError("frame 0x%02x inside a download" % t)

    def delete(self, share, name, flags=0):
        return self.req(0x24, nm(share) + nm(name) + bytes([flags]))

    def mkdir(self, share, path):
        return self.req(0x26, nm(share) + nm(path))

    def rename(self, share, a, b, flags=0):
        return self.req(0x25, nm(share) + nm(a) + nm(b) + bytes([flags]))


OKF = (0x15, b"")


def errf(name, fatal=0):
    return (0x12, struct.pack(">HB", E[name], fatal))


# --------------------------------------------------------------------------
# Tests against the default plain server
# --------------------------------------------------------------------------

class Env(object):
    pass


def wipe(env):
    for d in (env.files, env.quota):
        for entry in os.listdir(d):
            path = os.path.join(d, entry)
            if is_junction(path):
                os.rmdir(path)                  # the junction only, never what it points to
            elif os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            else:
                os.unlink(path)


def is_junction(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and bool(getattr(st, "st_file_attributes", 0) & 0x400)


def junction(link, target):
    """A Windows junction, as mklink /J makes it (no privilege needed)."""
    r = subprocess.run(["cmd", "/c", "mklink", "/J", link, target], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise AssertionError("mklink /J failed: %s" % r.stdout.decode(errors="replace"))


def put(env, name, data, where=None):
    with open(os.path.join(where or env.files, name), "wb") as fh:
        fh.write(data)


def t_examples(env):
    """Section 11, byte for byte, read from the specification itself."""
    s, d = env.srv, env.files
    ex = Examples()
    ok = ex("S", 0x15)
    for n in range(1, 4):
        eq(ex("S", 0x15, n), ok, "every OK example is the same five bytes")
    c = C(s.port, hello=False)
    c.raw(ex("C", 0x10))
    eq(c.read_n(19), ex("S", 0x11), "HELLO_OK example")
    # upload a.txt with RESUME and nothing to resume
    c.raw(ex("C", 0x32))
    eq(c.read_n(13), ex("S", 0x33), "UPLOAD_OK example")
    c.raw(ex("C", 0x34))
    c.raw(ex("C", 0x35))
    eq(c.read_n(5), ok, "OK example")
    eq(open(os.path.join(d, "a.txt"), "rb").read(), b"hello\n", "stored content")
    # the listing example needs the example's times, a 5 GiB file and a folder
    t0 = datetime.datetime(2025, 11, 11, tzinfo=datetime.timezone.utc).timestamp()
    os.utime(os.path.join(d, "a.txt"), (t0, t0))
    big = os.path.join(d, unicodedata.normalize("NFC", "résumé.pdf"))
    with open(big, "wb") as fh:
        fh.truncate(5 << 30)
    os.utime(big, (t0 + 60, t0 + 60))
    os.mkdir(os.path.join(d, "Shows"))
    os.utime(os.path.join(d, "Shows"), (t0 + 120, t0 + 120))
    c.raw(ex("C", 0x22, 0))
    page = ex("S", 0x23)
    eq(c.read_n(len(page)), page, "LIST_PAGE example")
    c.raw(ex("C", 0x22, 1))
    eq(c.read_n(8), hx("23 00 00 00 03  00  00 00"), "LIST of Shows, empty")
    c.raw(ex("C", 0x26))
    eq(c.read_n(5), ok, "MKDIR example")
    check(os.path.isdir(os.path.join(d, "Shows", "Firefly (2002)")), "the folder was made")
    c.raw(ex("C", 0x30))
    answer = ex("S", 0x31) + ex("S", 0x34) + ex("S", 0x35)
    eq(c.read_n(len(answer)), answer, "DOWNLOAD example")
    c.raw(ex("C", 0x25, 0))
    eq(c.read_n(5), ok, "RENAME into a folder example")
    eq(open(os.path.join(d, "Shows", "a.txt"), "rb").read(), b"hello\n", "moved")
    c.raw(ex("C", 0x24, 0))
    eq(c.read_n(8), ex("S", 0x12, 0), "DELETE FOLDER_NOT_EMPTY example")
    c.raw(ex("C", 0x25, 1))
    eq(c.read_n(8), ex("S", 0x12, 1), "INVALID_MOVE example")
    c.raw(ex("C", 0x24, 1))
    eq(c.read_n(5), ok, "DELETE RECURSIVE example")
    check(not os.path.exists(os.path.join(d, "Shows")), "the folder is gone with everything in it")
    c.raw(ex("C", 0x25, 2))
    eq(c.read_n(8), ex("S", 0x12, 2), "RENAME NOT_FOUND example")
    eq(c.req(0x13), (0x14, b""), "connection stays open after NOT_FOUND")
    c.close()
    s.expect()
    ex.all_taken()


def t_refusals(env):
    """The table 'Inputs a server must refuse' in section 11."""
    s = env.srv
    c = C(s.port, hello=False)
    c.raw(documented("01 05 61 2e 74 78 74"))
    eq(c.rest(), b"", "a frame no client sends first: close, nothing sent")
    s.expect(["first-frame-not-hello"])

    c = C(s.port, hello=False)
    c.raw(documented("10 00 00 00 08 50 52 54 58 00 01 00 01"))
    eq(c.rest(), b"", "magic PRTX: close, nothing sent")
    s.expect(["hello-bad-magic"])

    c = C(s.port, hello=False)
    c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 3, 9)))
    eq(c.rest(), documented("12 00 00 00 03 00 04 01"), "HELLO 3..9")
    s.expect([], ["no-common-version"])

    c = C(s.port)
    c.raw(documented("34 00 01 00 01"))
    eq(c.rest(), documented("12 00 00 00 03 00 02 01"), "65,537-byte DATA")
    s.expect(["frame-too-large"])

    c = C(s.port)
    c.raw(documented("13 00 00 00 01 00"))
    eq(c.rest(), documented("12 00 00 00 03 00 01 01"), "PING with a payload")
    s.expect(["payload-layout"])

    c = C(s.port)
    c.raw(frame(0x24, nm("files") + documented("00 02 c0 af") + b"\x00"))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["path-bad-utf8"])

    c = C(s.port)
    deep = "/".join(["d"] * 33).encode()
    for raw in ("00 04 61 2f 2f 62", "00 02 2f 61", "00 02 61 2f", "00 06 61 2f 2e 2e 2f 62", "00 03 61 5c 62",
                "%04x %s" % (len(deep), deep.hex()),
                "00 0a 61 e2 80 ae 66 64 70 2e 65 78", "00 04 61 e2 80 8b"):
        for ftype, tail in ((0x30, struct.pack(">Q", 0)), (0x24, b"\x00"), (0x32, struct.pack(">QB", 1, 0)), (0x26, b"")):
            eq(c.req(ftype, nm("files") + hx(raw) + tail), errf("INVALID_NAME"), "path " + raw[:40])
    eq(c.req(0x13), (0x14, b""), "still open after INVALID_NAME")
    s.expect()

    c = C(s.port)
    c.raw(frame(0x30, nm("files") + struct.pack(">H", 4097) + b"a" * 4097 + struct.pack(">Q", 0)))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["path-too-long"])

    c = C(s.port)
    c.raw(frame(0x24, nm("files") + nm("a") + b"\x01"))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["undefined-flag"])

    # NFD name: accepted, stored and listed in NFC
    c = C(s.port)
    eq(c.upload("files", documented("65 cc 81 2e 74 78 74"), b"x"), OKF, "upload under an NFD name")
    more, entries = c.list_page("files")
    check((documented("c3 a9 2e 74 78 74"), 1) in [(e[0], e[1]) for e in entries], "NFC name listed: %r" % (entries,))
    check("é.txt" in os.listdir(env.files), "stored under the NFC name")
    c.close()
    s.expect([], ["name-not-nfc"])

    c = C(s.port)
    c.raw(frame(0x32, nm("files") + nm("f") + struct.pack(">QB", 1, 4)))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["undefined-flag"])

    c = C(s.port)
    c.raw(frame(0x32, nm("files") + nm("f") + hx("80 00 00 00 00 00 00 00") + b"\x00"))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["u64-too-large"])

    c = C(s.port)
    eq(c.upload_start("files", "six.txt", 6), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
    c.raw(frame(0x34, b"hello"))
    c.raw(frame(0x35, hashlib.sha256(b"hello").digest()))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["end-before-size"])
    check("six.txt" not in os.listdir(env.files), "nothing stored")
    # 7.6 r9: after a protocol error the bytes are discarded, so RESUME finds nothing
    c = C(s.port)
    eq(c.upload_start("files", "six.txt", 6, RESUME), (0x33, struct.pack(">Q", 0)), "no partial kept")
    c.close()
    s.expect()


def t_handshake(env):
    s = env.srv
    c = C(s.port)
    eq(c.hello_ok, (1, 255, 300, 1 << 30), "HELLO_OK fields")
    eq(c.req(0x13), (0x14, b""), "PING")
    c.close()
    # extra bytes after max_version are ignored (6.1 r3); a range around 1 selects 1
    c = C(s.port, hello=False)
    c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 7) + b"future fields"))
    t, p = c.recv()
    eq((t, struct.unpack(">HHHQ", p)[0]), (0x11, 1), "HELLO 1..7 with extra bytes")
    c.close()
    s.expect()
    # reversed versions: malformed, reported because the magic was right
    c = C(s.port, hello=False)
    c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 3, 2)))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["hello-versions-reversed"])
    # HELLO too short, and HELLO too long: closed silently (6.1 r2)
    c = C(s.port, hello=False)
    c.raw(hx("10 00 00 00 07 50 52 54 53 00 02 00"))
    eq(c.rest(), b"", "short HELLO")
    c = C(s.port, hello=False)
    c.raw(hx("10 00 01 00 01 50 52 54 53"))
    eq(c.rest(), b"", "oversized HELLO")
    s.expect(["hello-bad-length", "hello-bad-length"])
    # a connection that says nothing and leaves is not a violation
    C(s.port, hello=False).close()
    s.expect()


def t_shares(env):
    s = env.srv
    c = C(s.port)
    eq(c.shares(), [("files", 2, 0, 0), ("pub", 1, 0, 3), ("quota", 2, 1000, 0)], "SHARES")
    eq(c.list_page("nosuch"), errf("ACCESS_DENIED"), "unknown share")
    eq(c.req(0x30, nm("nosuch") + nm("a//b") + struct.pack(">Q", 0)), errf("ACCESS_DENIED"),
       "ACCESS_DENIED comes before INVALID_NAME")
    eq(c.req(0x24, nm("x" * 1024) + nm("a") + b"\0"), errf("ACCESS_DENIED"), "a 1,024-byte share name is only unknown")
    c.close()
    s.expect()


def t_paging(env):
    s = env.srv
    names = sorted(("f%02d.bin" % i).encode() for i in range(30))
    for n in names:
        put(env, n.decode(), b"12345")
    put(env, "Z.txt", b"")          # byte order: upper case sorts before lower case
    put(env, "é.txt", b"")      # and non-ASCII after ASCII
    want = [b"Z.txt"] + names + ["é.txt".encode()]
    c = C(s.port)
    got, pages = c.list_all("files", limit=7)
    eq(got, want, "paged listing")
    eq(pages, 5, "pages of 7 for 32 files")
    more, entries = c.list_page("files", limit=0)
    eq((more, [e[0] for e in entries]), (0, want), "limit 0")
    eq(entries[1][1], 5, "size in listing")
    more, entries = c.list_page("files", after="f10", limit=2)
    eq((more, [e[0] for e in entries]), (1, [b"f10.bin", b"f11.bin"]), "after need not exist")
    more, entries = c.list_page("files", after="f29.bin", limit=1)
    eq((more, [e[0] for e in entries]), (0, ["é.txt".encode()]), "last page")
    eq(c.list_page("files", after="é.txt"), (0, []), "past the end")
    more, entries = c.list_page("files", limit=32)
    eq((more, len(entries)), (0, 32), "limit equal to the number of files")
    # a page never exceeds one frame
    wipe(env)
    long_names = sorted(("%03d" % i + "n" * 197).encode() for i in range(400))
    for n in long_names:
        put(env, n.decode(), b"")
    more, entries = c.list_page("files")
    eq((more, len(entries)), (1, (65536 - 3) // (2 + 200 + 1 + 16)), "frame-bounded page")
    got, pages = c.list_all("files")
    eq((got, pages), (long_names, 2), "whole share in two frames")
    c.close()
    s.expect()


def t_roundtrip(env):
    s = env.srv
    data = os.urandom(200000)
    c = C(s.port)
    eq(c.upload("files", "blob.bin", data), OKF, "upload")
    eq(open(os.path.join(env.files, "blob.bin"), "rb").read(), data, "stored bytes")
    size, mtime, got, digest = c.download("files", "blob.bin")
    eq((size, got == data, digest), (len(data), True, hashlib.sha256(data).digest()), "download")
    eq(mtime, os.stat(os.path.join(env.files, "blob.bin")).st_mtime_ns // 1000000, "mtime in ms")
    # offsets
    size, _, got, digest = c.download("files", "blob.bin", 123457)
    eq((size, got == data[123457:], digest), (len(data), True, hashlib.sha256(data).digest()), "offset")
    size, _, got, digest = c.download("files", "blob.bin", len(data))
    eq((got, digest), (b"", hashlib.sha256(data).digest()), "offset = size: no DATA, whole digest")
    eq(c.download("files", "blob.bin", len(data) + 1), errf("INVALID_OFFSET"), "offset > size")
    eq(c.download("files", "nothing"), errf("NOT_FOUND"), "missing file")
    # empty file
    eq(c.upload("files", "empty", b""), OKF, "empty upload")
    eq(c.download("files", "empty")[2:], (b"", hashlib.sha256(b"").digest()), "empty download")
    # exactly one full frame
    one = os.urandom(65536)
    eq(c.upload("files", "one", one), OKF, "65,536-byte upload")
    eq(c.download("files", "one")[2], one, "65,536-byte download")
    # wrong digest: HASH_MISMATCH, not fatal, nothing stored, nothing kept
    eq(c.upload("files", "bad", b"abc", digest=b"\0" * 32), errf("HASH_MISMATCH"), "bad digest")
    eq(c.download("files", "bad"), errf("NOT_FOUND"), "nothing stored after HASH_MISMATCH")
    eq(c.upload_start("files", "bad", 3, RESUME), (0x33, struct.pack(">Q", 0)), "nothing kept")
    c.close()
    # second client at the same time
    a, b = C(s.port), C(s.port)
    eq(a.upload_start("files", "par-a", 4), (0x33, struct.pack(">Q", 0)), "a starts")
    eq(b.upload("files", "par-b", b"bbbb"), OKF, "b uploads meanwhile")
    eq(b.download("files", "par-b")[2], b"bbbb", "b downloads meanwhile")
    a.send_data(b"aaaa")
    eq(a.req(0x35, hashlib.sha256(b"aaaa").digest()), OKF, "a finishes")
    a.close()
    b.close()
    s.expect(["upload-digest-wrong"])
    eq(sorted(n for n in os.listdir(env.files) if n.startswith(".")), [], "no staging files left")


def t_resume(env):
    s = env.srv
    data = os.urandom(300000)
    full = hashlib.sha256(data).digest()
    c = C(s.port)
    eq(c.upload_start("files", "big", len(data), RESUME), (0x33, struct.pack(">Q", 0)), "first attempt")
    c.send_data(data[:131072])
    c.raw(frame(0x34, data[131072:196608])[:1000])        # and part of a third frame
    c.close()
    s.settle()
    c = C(s.port)
    eq(c.list_page("files"), (0, []), "an interrupted upload is not listed")
    eq(c.download("files", "big"), errf("NOT_FOUND"), "nor downloadable")
    t, p = c.upload_start("files", "big", len(data), RESUME)
    eq(t, 0x33, "UPLOAD_OK on resume")
    offset = struct.unpack(">Q", p)[0]
    check(0 < offset <= 132072, "resume offset %d" % offset)
    c.send_data(data[offset:])
    eq(c.req(0x35, full), OKF, "resumed upload stored")
    eq(c.download("files", "big")[2] == data, True, "resumed content")
    c.close()
    s.expect()
    # RESUME with another size, and no RESUME at all: the server holds nothing
    for flags, size in ((RESUME | OVERWRITE, len(data) - 1), (OVERWRITE, len(data))):
        c = C(s.port)
        c.upload_start("files", "big", len(data), RESUME | OVERWRITE)
        c.send_data(data[:65536])
        c.close()
        s.settle()
        c = C(s.port)
        eq(c.upload_start("files", "big", size, flags), (0x33, struct.pack(">Q", 0)), "offset 0")
        c.close()
        s.settle()
    s.expect()
    # resume, but the client's file changed: HASH_MISMATCH, then from 0 (7.6 r10)
    wipe(env)
    c = C(s.port)
    c.upload_start("files", "chg", 100000, RESUME)
    c.send_data(data[:65536])
    c.close()
    s.settle()
    changed = os.urandom(100000)
    c = C(s.port)
    eq(c.upload("files", "chg", changed, RESUME), errf("HASH_MISMATCH"), "changed file on resume")
    eq(c.upload("files", "chg", changed, RESUME), OKF, "restart from 0")
    eq(c.download("files", "chg")[2] == changed, True, "content after restart")
    c.close()
    s.expect([], ["resumed-upload-digest-mismatch"])


def t_overwrite(env):
    s = env.srv
    c = C(s.port)
    eq(c.upload("files", "o.txt", b"one"), OKF, "create")
    eq(c.upload_start("files", "o.txt", 3), errf("ALREADY_EXISTS"), "upload without OVERWRITE")
    eq(c.upload_start("files", "o.txt", 3, RESUME), errf("ALREADY_EXISTS"), "RESUME is not OVERWRITE")
    eq(c.download("files", "o.txt")[2], b"one", "untouched")
    eq(c.upload("files", "o.txt", b"two!", OVERWRITE), OKF, "upload with OVERWRITE")
    eq(c.download("files", "o.txt")[2], b"two!", "replaced")
    # a file created during an upload without OVERWRITE is not replaced (7.6 r8)
    eq(c.upload_start("files", "race", 3), (0x33, struct.pack(">Q", 0)), "start")
    put(env, "race", b"other")
    c.send_data(b"abc")
    eq(c.req(0x35, hashlib.sha256(b"abc").digest()), errf("ALREADY_EXISTS"), "created meanwhile")
    eq(c.download("files", "race")[2], b"other", "the other file survives")
    # rename
    eq(c.upload("files", "p.txt", b"pp"), OKF, "second file")
    eq(c.rename("files", "o.txt", "p.txt"), errf("ALREADY_EXISTS"), "rename without OVERWRITE")
    eq(c.rename("files", "missing", "p.txt"), errf("NOT_FOUND"), "NOT_FOUND before ALREADY_EXISTS")
    eq(c.rename("files", "o.txt", "o.txt"), OKF, "rename to itself")
    eq(c.rename("files", "o.txt", "q.txt"), OKF, "plain rename")
    eq(c.download("files", "o.txt"), errf("NOT_FOUND"), "old name gone")
    eq(c.rename("files", "q.txt", "p.txt", OVERWRITE), OKF, "rename with OVERWRITE")
    eq(c.download("files", "p.txt")[2], b"two!", "replaced by rename")
    eq(c.delete("files", "p.txt"), OKF, "delete")
    eq(c.delete("files", "p.txt"), errf("NOT_FOUND"), "delete again")
    c.raw(frame(0x25, nm("files") + nm("a") + nm("b") + b"\x02"))
    c.expect_error("MALFORMED_FRAME", 1)
    s.expect(["undefined-flag"])


def t_names(env):
    s = env.srv
    c = C(s.port)
    bad = ["a//b", "/a", "a/", "a/../b", "a/./b", "ok/.hidden", "a\\b", ".hidden", "..", ".", "a\x00b", "a\x1fb", "a\x7fb", "a\u0085b", "a b",
           "a b", "a‪b", "a‮b", "a⁦b", "a⁩b", "a​b", "a⁠b",
           "a﻿b", "x" * 256, "é" * 128]
    for name in bad:
        eq(c.upload_start("files", name, 1), errf("INVALID_NAME"), "upload %r" % name)
        eq(c.download("files", name), errf("INVALID_NAME"), "download %r" % name)
        eq(c.rename("files", "good", name), errf("INVALID_NAME"), "rename to %r" % name)
    good = ["x" * 255, "a‎b", "a‏b", "a؜b", "a‌b", "a‍b", "a b", "a b",
            "COM1", "a:b", "\U0001f600.txt", "trailing.", "é" * 127]
    if os.name != "nt":
        for name in good:
            eq(c.upload("files", name, b"v"), OKF, "upload %r" % name)
        got, _ = c.list_all("files")
        eq(got, sorted(n.encode() for n in good), "valid names listed in byte order")
    nfd = "é" * 100                  # 300 bytes as sent, 200 bytes in NFC: valid (5.1 r4)
    eq(c.upload("files", nfd, b"v"), OKF, "length is judged after normalization")
    s.expect([], ["name-not-nfc"])
    # syntax errors are fatal
    for payload, kind in ((nm("files") + nm("") + b"\0", "path-empty"),
                          (nm("files") + struct.pack(">H", 4097) + b"x" * 4097 + b"\0", "path-too-long"),
                          (struct.pack(">H", 1025) + b"x" * 1025 + nm("a") + b"\0", "name-too-long"),
                          (nm("files") + hx("00 03 ed a0 80") + b"\0", "path-bad-utf8"),          # surrogate
                          (nm("files") + hx("00 04 f4 90 80 80") + b"\0", "path-bad-utf8"),       # > U+10FFFF
                          (nm("") + nm("ab") + b"\0", "name-empty"),
                          (nm("") + nm("a"), "payload-layout"),      # too short for any DELETE
                          (nm("files") + nm("a") + b"\0x", "payload-layout"),
                          (nm("files") + nm("a") + b"\x05", "undefined-flag"),
                          (nm("files") + hx("00 09 61"), "payload-layout")):
        k = C(s.port)
        k.raw(frame(0x24, payload))
        k.expect_error("MALFORMED_FRAME", 1)
        s.expect([kind])
    c.close()
    s.expect()


def t_readonly(env):
    s = env.srv
    c = C(s.port)
    eq(c.list_page("pub")[1][0][:2], (b"r.txt", 3), "listing a read-only share")
    eq(c.download("pub", "r.txt")[2], b"ro\n", "download from a read-only share")
    eq(c.upload_start("pub", "new", 1), errf("READ_ONLY"), "UPLOAD")
    eq(c.upload_start("pub", "r.txt", 1, OVERWRITE), errf("READ_ONLY"), "UPLOAD with OVERWRITE")
    eq(c.delete("pub", "r.txt"), errf("READ_ONLY"), "DELETE")
    eq(c.rename("pub", "r.txt", "s.txt"), errf("READ_ONLY"), "RENAME")
    eq(c.upload_start("pub", "a//b", 1), errf("READ_ONLY"), "READ_ONLY comes before INVALID_NAME")
    eq(c.mkdir("pub", "d"), errf("READ_ONLY"), "MKDIR")
    eq(c.delete("pub", "nothing"), errf("READ_ONLY"), "READ_ONLY comes before NOT_FOUND")
    eq(os.listdir(env.pub), ["r.txt"], "nothing changed")
    c.close()
    s.expect()


def t_malformed(env):
    s = env.srv
    cases = [
        (hx("7f 00 00 00 00"), "UNEXPECTED_FRAME", "undefined-frame-type"),
        (hx("01 00 00 00 00"), "UNEXPECTED_FRAME", "undefined-frame-type"),
        (hx("15 00 00 00 00"), "UNEXPECTED_FRAME", "server-only-frame"),
        (hx("11 00 00 00 00"), "UNEXPECTED_FRAME", "server-only-frame"),
        (frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)), "UNEXPECTED_FRAME", "second-hello"),
        (frame(0x34, b"x"), "UNEXPECTED_FRAME", "data-outside-transfer"),
        (frame(0x35, b"\0" * 32), "UNEXPECTED_FRAME", "data-outside-transfer"),
        (hx("7f 00 01 00 01"), "FRAME_TOO_LARGE", "frame-too-large"),          # length before type
        (hx("13 ff ff ff ff"), "FRAME_TOO_LARGE", "frame-too-large"),
        (hx("20 00 00 00 02 00 00"), "MALFORMED_FRAME", "payload-layout"),
        (frame(0x22, nm("files") + nm("") + b"\x00"), "MALFORMED_FRAME", "payload-layout"),
        (frame(0x22, nm("files") + nm("") + b"\x00\x00\x00"), "MALFORMED_FRAME", "payload-layout"),
        (frame(0x30, nm("files") + nm("a") + b"\xff" * 8), "MALFORMED_FRAME", "u64-too-large"),
        (frame(0x30, nm("files") + nm("a") + b"\0" * 7), "MALFORMED_FRAME", "payload-layout"),
    ]
    for raw, error, kind in cases:
        c = C(s.port)
        c.raw(raw)
        c.expect_error(error, 1)
        s.expect([kind])
    # inside an upload
    for raw, error, kind in [
        (frame(0x34, b""), "MALFORMED_FRAME", "data-empty"),
        (frame(0x34, b"12345"), "MALFORMED_FRAME", "data-beyond-size"),
        (frame(0x34, b"1234") + frame(0x34, b"5"), "MALFORMED_FRAME", "data-beyond-size"),
        (frame(0x34, b"1234") + frame(0x35, b"\0" * 31), "MALFORMED_FRAME", "payload-layout"),
        (frame(0x35, b"\0" * 32), "MALFORMED_FRAME", "end-before-size"),
        (documented("34 00 01 00 01"), "FRAME_TOO_LARGE", "frame-too-large"),
        (hx("15 00 00 00 00"), "UNEXPECTED_FRAME", "server-only-frame"),
        (hx("99 00 00 00 00"), "UNEXPECTED_FRAME", "undefined-frame-type"),
    ]:
        c = C(s.port)
        eq(c.upload_start("files", "m", 4), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
        c.raw(raw)
        c.expect_error(error, 1)
        s.expect([kind])
    eq(os.listdir(env.files), [], "nothing stored, nothing kept")


def t_request_during_upload(env):
    s = env.srv
    for raw in (frame(0x13), frame(0x20), frame(0x22, nm("files") + nm("") + nm("") + b"\0\0"),
                frame(0x32, nm("files") + nm("other") + struct.pack(">QB", 1, 0))):
        c = C(s.port)
        eq(c.upload_start("files", "u", 10), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
        c.raw(frame(0x34, b"12345"))
        c.raw(raw)
        c.expect_error("UNEXPECTED_FRAME", 1)
        s.expect(["request-during-upload"])
    # a protocol error discards the bytes (7.6 r9)
    c = C(s.port)
    eq(c.upload_start("files", "u", 10, RESUME), (0x33, struct.pack(">Q", 0)), "nothing kept")
    c.close()
    s.expect()


def t_pipelining(env):
    s = env.srv
    put(env, "d.bin", os.urandom(300000))
    c = C(s.port)
    c.raw(frame(0x13) + frame(0x13))
    eq((c.recv(), c.recv()), ((0x14, b""), (0x14, b"")), "both answered")
    c.close()
    s.expect(["request-before-response"])
    # a request sent while a download is still arriving
    c = C(s.port)
    c.raw(frame(0x30, nm("files") + nm("d.bin") + struct.pack(">Q", 0)) + frame(0x13))
    frames = []
    while not frames or frames[-1][0] != 0x14:
        frames.append(c.recv())
    eq([f[0] for f in frames], [0x31, 0x34, 0x34, 0x34, 0x34, 0x34, 0x35, 0x14], "download then PONG")
    c.close()
    s.expect(["request-before-response"])
    # DATA before UPLOAD_OK (7.6 r3)
    c = C(s.port)
    c.raw(frame(0x32, nm("files") + nm("early") + struct.pack(">QB", 3, 0)) + frame(0x34, b"abc")
          + frame(0x35, hashlib.sha256(b"abc").digest()))
    eq((c.recv(), c.recv()), ((0x33, struct.pack(">Q", 0)), OKF), "served all the same")
    c.close()
    s.expect(["data-before-upload-ok"])
    # ... and when the UPLOAD is refused, the DATA arrives in READY
    c = C(s.port)
    c.raw(frame(0x32, nm("files") + nm("early") + struct.pack(">QB", 3, 0)) + frame(0x34, b"abc"))
    eq(c.recv(), errf("ALREADY_EXISTS"), "refused")
    c.expect_error("UNEXPECTED_FRAME", 1)
    s.expect(["data-before-upload-ok", "data-outside-transfer"])
    # the next request before the OK that ends an upload
    c = C(s.port)
    eq(c.upload_start("files", "early2", 3), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
    c.raw(frame(0x34, b"abc") + frame(0x35, hashlib.sha256(b"abc").digest()) + frame(0x13))
    eq((c.recv(), c.recv()), (OKF, (0x14, b"")), "OK then PONG")
    c.close()
    s.expect(["request-before-response"])
    # a request sent together with HELLO is only noted
    c = C(s.port, hello=False)
    c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)) + frame(0x13))
    eq((c.recv()[0], c.recv()), (0x11, (0x14, b"")), "HELLO_OK then PONG")
    c.close()
    s.expect([], ["bytes-before-hello-ok"])


def t_busy_and_quota(env):
    s = env.srv
    a, b = C(s.port), C(s.port)
    put(env, "x", b"old")
    eq(a.upload_start("files", "x", 5, OVERWRITE), (0x33, struct.pack(">Q", 0)), "a starts")
    eq(b.upload_start("files", "x", 5, OVERWRITE), errf("BUSY"), "second upload to the name")
    eq(b.upload_start("files", "x", 5), errf("ALREADY_EXISTS"), "ALREADY_EXISTS comes before BUSY")
    eq(b.download("files", "x")[2], b"old", "the previous file is still served")
    eq(b.list_page("files")[1][0][:2], (b"x", 3), "and listed")
    eq(b.delete("files", "x"), OKF, "and can be deleted")
    eq(b.download("files", "x"), errf("NOT_FOUND"), "then there is nothing")
    a.send_data(b"12345")
    eq(a.req(0x35, hashlib.sha256(b"12345").digest()), OKF, "a finishes")
    eq(b.download("files", "x")[2], b"12345", "new file")
    # quota
    eq(a.upload_start("quota", "big", 1001), errf("QUOTA_EXCEEDED"), "larger than the share")
    eq(a.upload_start("quota", "q1", 600), (0x33, struct.pack(">Q", 0)), "reserve 600")
    eq([x for x in b.shares() if x[0] == "quota"], [("quota", 2, 1000, 600)], "used counts the upload in progress")
    eq(b.upload_start("quota", "q2", 401), errf("QUOTA_EXCEEDED"), "no room for 401")
    a.send_data(b"q" * 600)
    eq(a.req(0x35, hashlib.sha256(b"q" * 600).digest()), OKF, "stored")
    eq(b.upload("quota", "q2", b"r" * 400), OKF, "exactly full")
    eq([x for x in b.shares() if x[0] == "quota"], [("quota", 2, 1000, 1000)], "full")
    eq(b.upload_start("quota", "q3", 1), errf("QUOTA_EXCEEDED"), "one byte too many")
    eq(b.upload_start("quota", "q3", 0), (0x33, struct.pack(">Q", 0)), "an empty file still fits")
    eq(b.req(0x35, hashlib.sha256(b"").digest()), OKF, "empty stored")
    eq(b.delete("quota", "q1"), OKF, "free 600")
    # a failed digest releases the reservation
    eq(b.upload("quota", "q4", b"z" * 600, digest=b"\1" * 32), errf("HASH_MISMATCH"), "bad digest")
    eq([x for x in b.shares() if x[0] == "quota"], [("quota", 2, 1000, 400)], "reservation released")
    # a kept partial upload keeps its reservation (7.6 r9)
    eq(a.upload_start("quota", "q5", 600, RESUME), (0x33, struct.pack(">Q", 0)), "start q5")
    a.send_data(b"k" * 100)
    a.close()
    s.settle()
    eq([x for x in b.shares() if x[0] == "quota"], [("quota", 2, 1000, 1000)], "kept partial still reserved")
    eq(b.upload_start("quota", "q6", 1), errf("QUOTA_EXCEEDED"), "so nothing else fits")
    t, p = b.upload_start("quota", "q5", 600, RESUME)
    eq((t, struct.unpack(">Q", p)[0]), (0x33, 100), "resumed within its own reservation")
    b.send_data(b"k" * 500)
    eq(b.req(0x35, hashlib.sha256(b"k" * 600).digest()), OKF, "q5 stored")
    # replacing a file needs room only for what it adds (7.6 r2); the share is full here
    quota = lambda conn: [x[3] for x in conn.shares() if x[0] == "quota"]
    eq(quota(b), [1000], "full before replacing")
    eq(b.upload("quota", "q5", b"n" * 600, OVERWRITE), OKF, "a file in a full share can be replaced")
    eq(b.upload_start("quota", "q5", 601, OVERWRITE), errf("QUOTA_EXCEEDED"), "one byte more than it replaces")
    eq(b.upload_start("quota", "q9", 600), errf("QUOTA_EXCEEDED"), "nothing is credited without a file to replace")
    eq(b.upload("quota", "q5", b"n" * 500, OVERWRITE), OKF, "a smaller replacement")
    eq(quota(b), [900], "and the room it gave back")
    eq(b.upload_start("quota", "q5", 600, OVERWRITE), (0x33, struct.pack(">Q", 0)), "replace 500 with 600")
    c = C(s.port)
    eq(quota(c), [1000], "used: the old file plus the difference")
    eq(c.upload_start("quota", "q7", 1), errf("QUOTA_EXCEEDED"), "the difference is reserved")
    # the file to be replaced is renamed away: the upload then needs room for all of itself
    eq(c.rename("quota", "q5", "q8"), OKF, "a rename is not refused or delayed by the upload")
    eq(quota(c), [1500], "the reservation is the whole size again")
    b.send_data(b"m" * 600)
    eq(b.req(0x35, hashlib.sha256(b"m" * 600).digest()), errf("QUOTA_EXCEEDED"), "no room when complete: refused after END")
    eq(b.req(0x13), (0x14, b""), "and the connection goes on")
    eq(quota(c), [900], "discarded, nothing stored")
    eq(c.download("quota", "q5"), errf("NOT_FOUND"), "nothing under the name")
    # 7.2: files this protocol does not show still take room
    for hidden in (".dot", unicodedata.normalize("NFD", "h\u00e9")):
        with open(os.path.join(env.quota, hidden), "wb") as fh:
            fh.write(b"h" * 30)
    eq(quota(c), [960], "hidden files are counted in used")
    eq(c.upload_start("quota", "q10", 41), errf("QUOTA_EXCEEDED"), "and against the capacity")
    for hidden in (".dot", unicodedata.normalize("NFD", "h\u00e9")):
        os.unlink(os.path.join(env.quota, hidden))
    eq(quota(c), [900], "and no longer once they are gone")
    c.close()
    eq(b.upload_start("files", "huge", (1 << 30) + 1), errf("FILE_TOO_LARGE"), "size > max_file_size")
    eq(b.upload_start("quota", "huge", (1 << 30) + 1), errf("FILE_TOO_LARGE"), "FILE_TOO_LARGE before QUOTA_EXCEEDED")
    b.close()
    s.expect(["upload-digest-wrong"])


def t_not_files(env):
    s = env.srv
    os.mkdir(os.path.join(env.files, "dir"))
    put(env, "real", b"data")
    put(env, ".dot", b"reserved")
    have_link = True
    try:
        os.symlink(os.path.join(env.files, "real"), os.path.join(env.files, "link"))
    except (OSError, NotImplementedError):
        have_link = False
    c = C(s.port)
    eq(c.list_all("files")[0], [b"dir", b"real"], "only regular files and folders are listed")
    eq(c.download("files", "dir"), errf("NOT_FOUND"), "download a folder")
    for name in ["dir"] + (["link"] if have_link else []):
        if name == "link":
            eq(c.download("files", name), errf("NOT_FOUND"), "download %s" % name)
            eq(c.delete("files", name), errf("NOT_FOUND"), "delete %s" % name)
            eq(c.rename("files", name, "elsewhere"), errf("NOT_FOUND"), "rename from %s" % name)
            eq(c.mkdir("files", name), errf("NAME_UNAVAILABLE"), "mkdir onto %s" % name)
        eq(c.upload_start("files", name, 1), errf("NAME_UNAVAILABLE"), "upload onto %s" % name)
        eq(c.upload_start("files", name, 1, OVERWRITE), errf("NAME_UNAVAILABLE"), "upload onto %s, OVERWRITE" % name)
        eq(c.rename("files", "real", name), errf("NAME_UNAVAILABLE"), "rename onto %s" % name)
        eq(c.rename("files", "real", name, OVERWRITE), errf("NAME_UNAVAILABLE"), "rename onto %s, OVERWRITE" % name)
    eq(c.upload_start("files", "dir", (1 << 30) + 1), errf("FILE_TOO_LARGE"), "FILE_TOO_LARGE before NAME_UNAVAILABLE")
    eq(c.mkdir("files", "dir"), errf("ALREADY_EXISTS"), "mkdir onto a folder")
    eq(c.mkdir("files", "real"), errf("ALREADY_EXISTS"), "mkdir onto a file")
    eq(c.download("files", ".dot"), errf("INVALID_NAME"), "reserved name")
    eq(sorted(os.listdir(env.files)), sorted([".dot", "dir", "real"] + (["link"] if have_link else [])), "disk unchanged")
    # a file whose name on disk is not NFC does not exist, and the server says so in its log
    nfd = "é.txt"
    put(env, nfd, b"decomposed")
    control = os.name != "nt"           # NTFS can't hold a control character in a name
    if control:
        put(env, "ctl\x07.txt", b"bell")
    if nfd in os.listdir(env.files):
        eq(c.list_all("files")[0], [b"dir", b"real"], "invalid names on disk are not listed")
        eq(c.download("files", "é.txt"), errf("NOT_FOUND"), "nor reachable under the NFC name")
        log = s.log()
        check("e\\u0301.txt" in log and "not in NFC" in log, "hidden NFD name is logged")
        if control:
            check("ctl\\u0007.txt" in log and "5.1 rule 5" in log, "hidden control-character name is logged, escaped")
        eq(log.count("e\\u0301.txt"), 1, "each hidden name is reported once")
    c.close()
    s.expect()


def t_folders(env):
    """5.2, 7.3, 7.4 and 7.6 for paths inside a share."""
    s, d = env.srv, env.files
    c = C(s.port)
    eq(c.mkdir("files", "A"), OKF, "mkdir")
    eq(c.mkdir("files", "A"), errf("ALREADY_EXISTS"), "mkdir twice")
    eq(c.mkdir("files", "B/C"), errf("NOT_FOUND"), "no mkdir -p")
    eq(c.mkdir("files", "A/B"), OKF, "nested mkdir")
    eq(c.upload("files", "A/B/f.txt", b"deep"), OKF, "upload into a nested folder")
    eq(c.upload_start("files", "Z/f.txt", 1), errf("NOT_FOUND"), "upload into a missing folder")
    eq(c.download("files", "A/B/f.txt")[2], b"deep", "download from a nested folder")
    more, entries = c.list_page("files", folder="A")
    eq([(e[0], e[1], e[3]) for e in entries], [(b"B", 0, 2)], "a folder's entries carry their kind")
    eq(c.list_page("files", folder="A/B/f.txt"), errf("NOT_FOUND"), "LIST of a file")
    eq(c.list_page("files", folder="Q"), errf("NOT_FOUND"), "LIST of a missing folder")
    eq(c.list_page("files", folder="A//B"), errf("INVALID_NAME"), "LIST of an invalid path")
    # moves
    eq(c.rename("files", "A/B/f.txt", "f.txt"), OKF, "move a file up")
    eq(c.rename("files", "f.txt", "Q/f.txt"), errf("NOT_FOUND"), "move into a missing folder")
    eq(c.rename("files", "A", "A/B/A"), errf("INVALID_MOVE"), "a folder into itself")
    eq(c.rename("files", "A", "A"), OKF, "a folder to itself")
    eq(c.rename("files", "f.txt", "A"), errf("NAME_UNAVAILABLE"), "a file onto a folder")
    eq(c.rename("files", "f.txt", "A", OVERWRITE), errf("NAME_UNAVAILABLE"), "a file onto a folder, OVERWRITE")
    eq(c.rename("files", "A", "f.txt", OVERWRITE), errf("ALREADY_EXISTS"), "a folder never replaces a file")
    eq(c.rename("files", "A", "M"), OKF, "rename a folder")
    eq(c.list_all("files", folder="M")[0], [b"B"], "with what is in it")
    eq(c.rename("files", "M/B", "B"), OKF, "move a folder up")
    # hidden entries and links block descent, and are deleted with their folder
    os.mkdir(os.path.join(d, "B", ".git"))
    put(env, ".dot", b"x", os.path.join(d, "B"))
    outside = os.path.join(env.tmp, "outside")
    os.mkdir(outside)
    put(env, "keep", b"keep", outside)
    have_link = True
    try:
        os.symlink(outside, os.path.join(d, "B", "out"))
    except (OSError, NotImplementedError):
        have_link = False
    eq(c.upload_start("files", "B/.git/x", 1), errf("INVALID_NAME"), "a hidden segment is invalid")
    if have_link:
        eq(c.list_page("files", folder="B/out"), errf("NOT_FOUND"), "a link is never followed")
        eq(c.upload_start("files", "B/out/x", 1), errf("NOT_FOUND"), "nor written through")
        eq(c.download("files", "B/out/keep"), errf("NOT_FOUND"), "nor read through")
    eq(c.list_all("files", folder="B")[0], [], "nothing shown in B")
    eq(c.delete("files", "B"), errf("FOLDER_NOT_EMPTY"), "hidden entries count")
    eq(c.delete("files", "B", RECURSIVE), OKF, "RECURSIVE")
    eq(os.listdir(outside), ["keep"], "nothing outside the folder touched")
    eq(c.delete("files", "M", RECURSIVE), OKF, "an empty folder, RECURSIVE")
    eq(c.delete("files", "f.txt", RECURSIVE), OKF, "a file, RECURSIVE")
    # an upload whose folder goes away is NOT_FOUND at END (7, 7.6 r8)
    eq(c.mkdir("files", "U"), OKF, "folder for an upload")
    eq(c.upload_start("files", "U/u.bin", 3), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
    os.rmdir(os.path.join(d, "U"))
    c.send_data(b"abc")
    eq(c.req(0x35, hashlib.sha256(b"abc").digest()), errf("NOT_FOUND"), "the folder is gone")
    eq(sorted(os.listdir(d)), [], "nothing left behind")
    # used counts every depth
    q = C(s.port)
    eq(q.mkdir("quota", "deep"), OKF, "mkdir in quota")
    eq(q.upload("quota", "deep/a", b"x" * 600), OKF, "600 bytes deep")
    eq([sh for sh in q.shares() if sh[0] == "quota"][0][3], 600, "used counts files in folders")
    eq(q.upload_start("quota", "b", 500), errf("QUOTA_EXCEEDED"), "and the capacity sees them")
    q.close()
    c.close()
    s.expect()


def t_junctions(env):
    """5.2 r10 and 7.2 for Windows junctions, which lstat reports as directories: through one, a
    client could list, read and write outside the share."""
    if os.name != "nt":
        return "SKIPPED: junctions exist only on Windows"
    s, d = env.srv, env.files
    outside = os.path.join(env.tmp, "junction-target")
    if not os.path.isdir(outside):
        os.mkdir(outside)
    put(env, "outside.txt", b"x" * 700, outside)
    junction(os.path.join(d, "probe"), outside)
    os.mkdir(os.path.join(d, "Shows"))
    put(env, "e1.mkv", b"e1", os.path.join(d, "Shows"))
    junction(os.path.join(d, "Shows", "probe"), outside)
    put(env, "x.txt", b"x")
    c = C(s.port)
    eq(c.list_all("files")[0], [b"Shows", b"x.txt"], "a junction is not listed")
    eq(c.list_all("files", folder="Shows")[0], [b"e1.mkv"], "nor inside a folder")
    eq(c.list_page("files", folder="probe"), errf("NOT_FOUND"), "nor entered for LIST")
    eq(c.download("files", "probe/outside.txt"), errf("NOT_FOUND"), "nor read through")
    eq(c.upload_start("files", "probe/new.txt", 1), errf("NOT_FOUND"), "nor written through")
    eq(c.mkdir("files", "probe/x"), errf("NOT_FOUND"), "nor made in")
    eq(c.delete("files", "probe/outside.txt"), errf("NOT_FOUND"), "nor deleted in")
    eq(c.rename("files", "probe/outside.txt", "stolen.txt"), errf("NOT_FOUND"), "nor moved from")
    eq(c.rename("files", "x.txt", "probe/x.txt"), errf("NOT_FOUND"), "nor moved into")
    eq(c.delete("files", "probe", RECURSIVE), errf("NOT_FOUND"), "the junction itself is not a folder")
    eq(c.mkdir("files", "probe"), errf("NAME_UNAVAILABLE"), "its name is taken by something not shown")
    eq(c.delete("files", "Shows", RECURSIVE), OKF, "a folder holding a junction, RECURSIVE")
    eq(os.listdir(outside), ["outside.txt"], "the junction's target is untouched")
    junction(os.path.join(env.quota, "linked"), outside)
    q = C(s.port)
    eq([sh for sh in q.shares() if sh[0] == "quota"][0][3], 0, "what a junction points to is not counted")
    q.close()
    c.close()
    s.expect()


def t_errors_logged(env):
    """8 r5: a log entry for every ERROR sent and every silent close."""
    s = env.srv
    before = s.log().count("ERROR NOT_FOUND fatal=0")
    c = C(s.port)
    eq(c.download("files", "absent-‮"[:6]), errf("NOT_FOUND"), "NOT_FOUND")
    c.close()
    s.settle()
    eq(s.log().count("ERROR NOT_FOUND fatal=0"), before + 1, "log entry for the ERROR")
    check("closing without sending anything" in s.log(), "log entry for silent closes")
    s.expect()


# --------------------------------------------------------------------------
# Servers started with other options
# --------------------------------------------------------------------------

def t_limits(env):
    s = Srv(env.tmp, "limits", ["--plain", "--user", "u", "--idle-seconds", "1", "--hello-seconds", "1",
                                "--frame-seconds", "1", "--stall-seconds", "1", "--max-connections", "3",
                                "--max-file-size", "5000", "--max-name-bytes", "1024"],
            ["files=" + env.files])
    try:
        c = C(s.port)
        eq(c.hello_ok, (1, 1024, 1, 5000), "overridden limits announced")
        t0 = time.time()
        eq(c.rest(half_close=False), hx("12 00 00 00 03 00 06 01"), "idle TIMEOUT")
        check(0.8 < time.time() - t0 < 3, "idle timeout after about 1 s")
        s.expect()
        c = C(s.port)                                   # PING restarts the idle timer
        for _ in range(4):
            time.sleep(0.6)
            eq(c.req(0x13), (0x14, b""), "PING keeps the connection")
        c.close()
        c = C(s.port, hello=False)                      # no HELLO at all: closed silently
        eq(c.rest(half_close=False), b"", "HELLO timeout, nothing sent")
        s.expect([], ["timeout-hello"])
        c = C(s.port, hello=False)                      # magic right, HELLO never completed
        c.raw(hx("10 00 00 00 08 50 52 54 53 00"))
        eq(c.rest(half_close=False), hx("12 00 00 00 03 00 06 01"), "HELLO timeout after the magic")
        s.expect([], ["timeout-hello"])
        c = C(s.port)                                   # a frame begun and not finished
        c.raw(hx("13 00 00"))
        eq(c.rest(half_close=False), hx("12 00 00 00 03 00 06 01"), "frame TIMEOUT")
        s.expect([], ["timeout-frame"])
        c = C(s.port)                                   # an upload that stalls is kept for resume
        eq(c.upload_start("files", "stall", 10, RESUME), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
        c.raw(frame(0x34, b"12345"))
        eq(c.rest(half_close=False), hx("12 00 00 00 03 00 06 01"), "transfer TIMEOUT")
        c = C(s.port)
        eq(c.upload_start("files", "stall", 10, RESUME), (0x33, struct.pack(">Q", 5)), "kept after a timeout")
        c.send_data(b"67890")
        eq(c.req(0x35, hashlib.sha256(b"1234567890").digest()), OKF, "completed")
        eq(c.upload_start("files", "toolarge", 5001), errf("FILE_TOO_LARGE"), "overridden max_file_size")
        eq(c.upload("files", "n" * 1024, b"x"), errf("INVALID_NAME"), "beyond the filesystem's name limit (5.1 r8)")
        c.close()
        s.expect([], ["timeout-transfer"])
        conns = [C(s.port) for _ in range(3)]           # connection limit
        c = C(s.port, hello=False)
        c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)))
        eq(c.rest(), hx("12 00 00 00 03 00 05 01"), "TOO_MANY_CONNECTIONS")
        c = C(s.port, hello=False)                      # 6.1 r4: no common version is said first
        c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 3, 9)))
        eq(c.rest(), documented("12 00 00 00 03 00 04 01"), "UNSUPPORTED_VERSION comes before TOO_MANY_CONNECTIONS")
        conns[0].close()
        s.settle()
        silent = [C(s.port, hello=False) for _ in range(3)]   # 9: counted from HELLO, not from connecting
        C(s.port).close()
        for k in silent:
            k.close()
        s.settle()
        C(s.port).close()
        for k in conns:
            k.close()
        s.expect([], ["over-connection-limit", "no-common-version"])
    finally:
        s.stop()
    s = Srv(env.tmp, "rate", ["--plain", "--user", "u", "--rate-window", "1", "--min-rate", "100000"],
            ["files=" + env.files])
    try:
        c = C(s.port)                                   # an upload slower than the minimum rate
        eq(c.upload_start("files", "slow", 1000000, RESUME), (0x33, struct.pack(">Q", 0)), "UPLOAD_OK")
        try:
            for _ in range(12):
                # Stop sending once the server has answered, as a client should: data sent to
                # a socket the server has closed draws a reset, and Windows then discards what
                # was received but not yet read, the ERROR included.
                if select.select([c.sock], [], [], 0)[0]:
                    break
                c.raw(frame(0x34, b"s" * 1000))
                time.sleep(0.25)
        except OSError:
            pass
        eq(c.rest(half_close=False), hx("12 00 00 00 03 00 06 01"), "rate TIMEOUT")
        s.expect([], ["timeout-rate"])
        c = C(s.port)                                   # a fast one is not cut off
        eq(c.upload("files", "fast", os.urandom(400000)), OKF, "fast upload")
        c.close()
        s.expect()
    finally:
        s.stop()
    s = Srv(env.tmp, "expiry", ["--plain", "--user", "u", "--partial-seconds", "0.3"], ["files=" + env.files])
    try:
        c = C(s.port)
        c.upload_start("files", "exp", 10, RESUME)
        c.raw(frame(0x34, b"12345"))
        c.close()
        s.settle()
        time.sleep(1.5)
        c = C(s.port)
        eq(c.upload_start("files", "exp", 10, RESUME), (0x33, struct.pack(">Q", 0)), "partial expired")
        c.close()
        s.expect()
    finally:
        s.stop()


def t_misbehave(env):
    data = os.urandom(150000)
    put(env, "m.bin", data)
    true = hashlib.sha256(data).digest()

    def start(mode):
        return Srv(env.tmp, "mis-" + mode, ["--plain", "--user", "u", "--misbehave", mode], ["files=" + env.files])

    s = start("wrong-digest")
    try:
        c = C(s.port)
        size, _, got, digest = c.download("files", "m.bin")
        check(got == data and digest != true, "wrong digest sent")
        eq(c.req(0x13), (0x14, b""), "connection survives")
        eq(s.judgements(), ([], []), "no judgement yet")
        c.download("files", "m.bin", 1000)              # what a client MUST NOT do (7.5 r5)
        c.close()
        s.expect(["resumed-after-digest-mismatch"])
        c = C(s.port)
        c.download("files", "m.bin", 0)
        c.close()
        s.expect()
    finally:
        s.stop()

    s = start("short-download")
    try:
        c = C(s.port)
        size, _, got, digest = c.download("files", "m.bin")
        eq((size, len(got), digest), (len(data), len(data) // 2, true), "END before the announced size")
        c.close()
        s.expect()
        c = C(s.port)
        c.download("files", "m.bin")
        c.raw(frame(0x13))                              # a client MUST close instead
        eq(c.rest(), b"", "server drops the client")
        s.expect(["continued-after-protocol-failure"])
    finally:
        s.stop()

    s = start("extra-data")
    try:
        c = C(s.port)
        size, _, got, digest = c.download("files", "m.bin")
        eq((size, len(got), got[:size] == data, digest), (len(data), len(data) + 16, True, true), "extra DATA")
        c.close()
        s.expect()
    finally:
        s.stop()

    s = start("drop-download")
    try:
        c = C(s.port)
        try:
            c.download("files", "m.bin")
            raise AssertionError("download completed")
        except EOFError:
            pass
        s.expect()
    finally:
        s.stop()

    s = start("hostile-names")
    try:
        c = C(s.port)
        names, _ = c.list_all("files", limit=2)
        for bad in (b"\x1b[2J\x1b[31mesc.txt", b"line\nbreak.txt", "‮gpj.exe".encode(), b"../x"):
            check(bad in names, "hostile name %r listed" % bad)
        check(b"m.bin" in names and names == sorted(names), "still ordered, real file present")
        c.close()
        s.expect()
    finally:
        s.stop()

    s = start("refuse-hello")
    try:
        c = C(s.port, hello=False)
        c.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)))
        eq(c.rest(), hx("12 00 00 00 03 00 05 01"), "fatal ERROR instead of HELLO_OK")
        s.expect()
    finally:
        s.stop()

    s = start("close-before-hello")
    try:
        c = C(s.port, hello=False)
        eq(c.rest(), b"", "closed without a byte")
        s.expect()
    finally:
        s.stop()


def t_cli(env):
    def run(extra):
        return subprocess.run([sys.executable, SERVER] + extra, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=20)
    share = ["--share", "files=" + env.files]
    check(run(["--port", "0"] + share).returncode != 0, "neither --plain nor --tls")
    check(run(["--port", "0", "--plain", "--tls", "--user", "u"] + share).returncode != 0, "both modes")
    check(run(["--port", "0", "--plain"] + share).returncode != 0, "--plain without --user")
    check(run(["--port", "0", "--plain", "--user", "u", "--share", ("s" * 65) + "=" + env.files]).returncode != 0,
          "65-byte share name")
    check(run(["--port", "0", "--plain", "--user", "u", "--host", "0.0.0.0"] + share).returncode != 0,
          "plaintext off loopback")
    eq(env.srv.first_line, "LISTENING %d\n" % env.srv.port, "first line of stdout")


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------

def t_tls(env):
    if ssl is None or not getattr(ssl, "HAS_TLSv1_3", False):
        return "SKIPPED: this Python has no TLS 1.3"
    if shutil.which("openssl") is None:
        return "SKIPPED: no openssl command"
    d = os.path.join(env.tmp, "tls")
    os.mkdir(d)

    def ossl(*argv, **kw):
        r = subprocess.run(["openssl"] + list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.decode())
        return r.stdout

    def make(name, cn, extra=()):
        key, crt = os.path.join(d, name + ".key"), os.path.join(d, name + ".pem")
        ossl("genpkey", "-algorithm", "ed25519", "-out", key)
        ossl("req", "-new", "-x509", "-key", key, "-out", crt, "-days", "30", "-subj", "/CN=" + cn, *extra)
        spki = ossl("pkey", "-in", key, "-pubout", "-outform", "DER")
        return key, crt, hashlib.sha256(spki).digest()

    try:
        skey, scrt, _ = make("server", "localhost", ("-addext", "subjectAltName=DNS:localhost"))
        akey, acrt, afp = make("alice", "alice")
        bkey, bcrt, bfp = make("bob", "bob")
        ckey, ccrt, cfp = make("carol", "carol")          # known to the TLS layer, not authorized
        mkey, mcrt, mfp = make("mallory", "mallory")      # unknown to everybody
    except RuntimeError as exc:
        return "SKIPPED: openssl could not make Ed25519 certificates: %s" % str(exc).strip()[:80]
    import base64
    authorized = os.path.join(d, "authorized")
    with open(authorized, "w") as fh:
        fh.write("# fingerprint user\n")
        fh.write("SHA256:%s alice\n" % base64.b64encode(afp).decode().rstrip("="))
        fh.write("SHA256:%s bob\n" % base64.b64encode(bfp).decode().rstrip("="))
        fh.write("%s carol\n" % cfp.hex())               # not the one form 3 item 8 defines
        fh.write("SHA256:%s= carol\n" % base64.b64encode(cfp).decode().rstrip("="))
        fh.write("%s carol\n" % base64.b64encode(cfp).decode().rstrip("="))
    bundle = os.path.join(d, "clients.pem")
    with open(bundle, "w") as fh:
        for crt in (acrt, bcrt, ccrt):
            fh.write(open(crt).read())

    def ctx(crt, key, alpn=("portus",), maximum=None):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.load_verify_locations(cafile=scrt)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        if maximum:
            c.maximum_version = maximum
        if crt:
            c.load_cert_chain(crt, key)
        if alpn:
            c.set_alpn_protocols(list(alpn))
        return c

    s = Srv(env.tmp, "tls", ["--tls", "--cert", scrt, "--key", skey, "--authorized", authorized,
                             "--client-certs", bundle], ["files=" + env.files, "pub=" + env.pub + ":ro"])
    try:
        data = os.urandom(100000)
        c = C(s.port, tls=ctx(acrt, akey))
        eq((c.sock.version(), c.sock.selected_alpn_protocol(), c.sock.session_reused),
           ("TLSv1.3", "portus", False), "TLS parameters")
        eq(c.hello_ok[0], 1, "HELLO_OK over TLS")
        eq(c.shares(), [("files", 2, 0, 0), ("pub", 1, 0, 3)], "every share for an authorized user")
        eq(c.upload("files", "t.bin", data), OKF, "upload over TLS")
        size, _, got, digest = c.download("files", "t.bin", 5)
        eq((got == data[5:], digest), (True, hashlib.sha256(data).digest()), "download over TLS")
        session = c.sock.session
        c.sock.unwrap()                                  # close_notify between frames: a clean end
        c.close()
        s.expect()
        check("user=alice" in s.log(), "principal is the user mapped to the key")
        check(session is None or not session.has_ticket, "no session ticket was issued (3 item 3)")

        c = C(s.port, tls=ctx(bcrt, bkey))               # a second key; and an unclean end
        eq(c.req(0x13), (0x14, b""), "bob is served")
        c.close()                                        # TCP close with no close_notify
        s.expect([], ["unclean-close"])
        check("user=bob" in s.log(), "second principal")

        def refused(context, what):
            k = None
            try:
                k = C(s.port, hello=False, tls=context)
                k.raw(frame(0x10, b"PRTS" + struct.pack(">HH", 1, 1)))
                got = k.rest()
            except (OSError, EOFError):
                got = b""
            finally:
                if k is not None:
                    k.close()                            # also when the write itself was refused
            eq(got, b"", what)

        refused(ctx(ccrt, ckey), "key listed only in other fingerprint forms: no protocol byte is answered")
        check(s.log().count("authorized file line") == 3, "each line in another form is reported")
        refused(ctx(mcrt, mkey), "certificate unknown to the TLS layer")
        refused(ctx(None, None), "no client certificate")
        refused(ctx(acrt, akey, maximum=ssl.TLSVersion.TLSv1_2), "TLS 1.2")
        s.expect()
        refused(ctx(acrt, akey, alpn=None), "no ALPN")
        refused(ctx(acrt, akey, alpn=("http/1.1",)), "another ALPN identifier")
        v, n = s.judgements()
        check(set(v) <= set(["alpn-not-portus"]) and not n, "ALPN refusals: %r %r" % (v, n))
        env.alpn_how = "%d of 2 refused after the handshake (VIOLATION alpn-not-portus), %d inside it" % (len(v), 2 - len(v))

        # revocation while connected
        a, b = C(s.port, tls=ctx(acrt, akey)), C(s.port, tls=ctx(bcrt, bkey))
        with open(authorized, "w") as fh:
            fh.write("SHA256:%s bob\n" % base64.b64encode(bfp).decode().rstrip("="))
        revoked_at = time.monotonic()
        a.expect_error("ACCESS_REVOKED", 1)              # 7, revocation: without sending anything
        check(time.monotonic() - revoked_at < 1.0, "an idle connection of a revoked key is closed within 1 s")
        eq(b.req(0x13), (0x14, b""), "the other user is untouched")
        b.sock.unwrap()
        b.close()
        refused(ctx(acrt, akey), "a revoked key cannot connect again")
        s.expect()
    finally:
        s.stop()
    return None


# --------------------------------------------------------------------------

def main():
    env = Env()
    env.tmp = tempfile.mkdtemp(prefix="portus-ref-test-")
    env.files, env.pub, env.quota = (os.path.join(env.tmp, n) for n in ("files", "pub", "quota"))
    for d in (env.files, env.pub, env.quota):
        os.mkdir(d)
    put(env, "r.txt", b"ro\n", env.pub)
    env.srv = Srv(env.tmp, "main", ["--plain", "--user", "tester", "--capacity", "quota=1000"],
                  ["files=" + env.files, "pub=" + env.pub + ":ro", "quota=" + env.quota])
    tests = [t_examples, t_refusals, t_handshake, t_shares, t_paging, t_roundtrip, t_resume, t_overwrite,
             t_names, t_readonly, t_malformed, t_request_during_upload, t_pipelining, t_busy_and_quota,
             t_not_files, t_folders, t_junctions, t_errors_logged, t_cli, t_limits, t_misbehave, t_tls]
    failed = skipped = 0
    try:
        for test in tests:
            wipe(env)
            started = time.time()
            try:
                env.srv.judgements()            # also waits for the last test's connections
                outcome = test(env)
                if outcome:
                    skipped += 1
                    print("skip %-26s %s" % (test.__name__[2:], outcome))
                else:
                    print("ok   %-26s %.1fs" % (test.__name__[2:], time.time() - started))
            except Exception as exc:
                failed += 1
                import traceback
                print("FAIL %-26s %s: %s" % (test.__name__[2:], type(exc).__name__, printable(str(exc))))
                for line in traceback.format_exc().splitlines():
                    print(printable(line))
                # The reference server's own log goes to a file deleted at the end: its last
                # lines are often what explains the failure.
                tail = env.srv.log().splitlines()[-25:]
                print("     the reference server's log, last %d lines:" % len(tail))
                for line in tail:
                    print("       " + printable(line))
            sys.stdout.flush()
            for client in CLIENTS:          # a failed test may have left connections open
                client.close()
            del CLIENTS[:]
        if getattr(env, "alpn_how", None):
            print("     (TLS: wrong or missing ALPN: %s)" % env.alpn_how)
    finally:
        env.srv.stop()
        shutil.rmtree(env.tmp, ignore_errors=True)
    total = len(tests)
    if failed:
        print("FAILED: %d of %d tests failed" % (failed, total))
        sys.exit(1)
    print("PASSED: %d tests passed, %d skipped, 0 failed" % (total - skipped, skipped))


if __name__ == "__main__":
    main()
