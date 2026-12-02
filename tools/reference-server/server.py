#!/usr/bin/env python3
"""Strict reference server for the Portus protocol.

Written from protocol.md alone.  Standard library only, Python 3.9+.

Besides serving the protocol it judges the client:
  VIOLATION ...  the client broke a MUST / MUST NOT, or did something a
                 conforming client never does
  NOTE ...       the client ignored a SHOULD, or did something unusual that the
                 document does not forbid
Both go to stdout and to --record FILE.  The server's own log (section 8 rule 5,
section 5.1 rule 11) goes to stderr as "LOG ..." lines.

Section numbers in comments ("7.6 r4") refer to protocol.md.
"""

import argparse
import base64
import errno
import hashlib
import os
import posixpath
import re
import socket
import stat
import struct
import sys
import threading
import time
import unicodedata

try:
    import ssl
except ImportError:  # pragma: no cover
    ssl = None

# --------------------------------------------------------------------------
# Constants from the document
# --------------------------------------------------------------------------

MAX_PAYLOAD = 65536                 # 4 r1
U64_LIMIT = (1 << 63) - 1           # 2
MAGIC = b"PRTS"                     # 6.1 r1
VERSION = 1                         # 6.1 r5
NAME_SYNTAX_MAX = 1024              # 5.1 r2
PATH_SYNTAX_MAX = 4096              # 5.2 r2
PATH_SEGMENTS_MAX = 32              # 5.2 r6
SHARE_NAME_MAX = 64                 # 5.1 r12
MAX_SHARES = 256                    # 7.2
ALPN = "portus"                       # 3 item 4
REVOCATION_POLL = 0.5               # 7, revocation: closed within 1 s

T_HELLO, T_HELLO_OK, T_ERROR, T_PING, T_PONG, T_OK = 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
T_LIST_SHARES, T_SHARES, T_LIST, T_LIST_PAGE, T_DELETE, T_RENAME = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
T_MKDIR = 0x26
T_DOWNLOAD, T_DOWNLOAD_OK, T_UPLOAD, T_UPLOAD_OK, T_DATA, T_END = 0x30, 0x31, 0x32, 0x33, 0x34, 0x35

TYPE_NAMES = {
    0x10: "HELLO", 0x11: "HELLO_OK", 0x12: "ERROR", 0x13: "PING", 0x14: "PONG", 0x15: "OK",
    0x20: "LIST_SHARES", 0x21: "SHARES", 0x22: "LIST", 0x23: "LIST_PAGE", 0x24: "DELETE",
    0x25: "RENAME", 0x26: "MKDIR", 0x30: "DOWNLOAD", 0x31: "DOWNLOAD_OK", 0x32: "UPLOAD", 0x33: "UPLOAD_OK",
    0x34: "DATA", 0x35: "END",
}
SERVER_ONLY = {T_HELLO_OK, T_ERROR, T_PONG, T_OK, T_SHARES, T_LIST_PAGE, T_DOWNLOAD_OK, T_UPLOAD_OK}
REQUESTS = {T_PING, T_LIST_SHARES, T_LIST, T_DELETE, T_RENAME, T_MKDIR, T_DOWNLOAD, T_UPLOAD}

# Smallest and largest payload each request layout can have (4 r3).  Used to
# refuse a frame from its header when no payload of that length can fit.
LAYOUT_BOUNDS = {
    T_PING: (0, 0),
    T_LIST_SHARES: (0, 0),
    T_LIST: (2 + 1 + 2 + 0 + 2 + 0 + 2, 2 + 1024 + 2 + 4096 + 2 + 1024 + 2),
    T_DELETE: (2 + 1 + 2 + 1 + 1, 2 + 1024 + 2 + 4096 + 1),
    T_RENAME: (3 * (2 + 1) + 1, 2 + 1024 + 2 * (2 + 4096) + 1),
    T_MKDIR: (2 * (2 + 1), 2 + 1024 + 2 + 4096),
    T_DOWNLOAD: (2 * (2 + 1) + 8, 2 + 1024 + 2 + 4096 + 8),
    T_UPLOAD: (2 * (2 + 1) + 9, 2 + 1024 + 2 + 4096 + 9),
}

E_MALFORMED_FRAME, E_FRAME_TOO_LARGE, E_UNEXPECTED_FRAME, E_UNSUPPORTED_VERSION = 1, 2, 3, 4
E_TOO_MANY_CONNECTIONS, E_TIMEOUT, E_INTERNAL_ERROR, E_ACCESS_REVOKED = 5, 6, 7, 8
E_ACCESS_DENIED, E_READ_ONLY, E_NOT_FOUND, E_INVALID_NAME = 0x100, 0x101, 0x102, 0x103
E_ALREADY_EXISTS, E_NAME_UNAVAILABLE, E_BUSY, E_FILE_TOO_LARGE = 0x104, 0x105, 0x106, 0x107
E_QUOTA_EXCEEDED, E_INVALID_OFFSET, E_HASH_MISMATCH, E_STORAGE_ERROR = 0x108, 0x109, 0x10A, 0x10B
E_FOLDER_NOT_EMPTY, E_INVALID_MOVE = 0x10C, 0x10D

ERROR_NAMES = {
    1: "MALFORMED_FRAME", 2: "FRAME_TOO_LARGE", 3: "UNEXPECTED_FRAME", 4: "UNSUPPORTED_VERSION",
    5: "TOO_MANY_CONNECTIONS", 6: "TIMEOUT", 7: "INTERNAL_ERROR", 8: "ACCESS_REVOKED",
    0x100: "ACCESS_DENIED", 0x101: "READ_ONLY", 0x102: "NOT_FOUND", 0x103: "INVALID_NAME",
    0x104: "ALREADY_EXISTS", 0x105: "NAME_UNAVAILABLE", 0x106: "BUSY", 0x107: "FILE_TOO_LARGE",
    0x108: "QUOTA_EXCEEDED", 0x109: "INVALID_OFFSET", 0x10A: "HASH_MISMATCH", 0x10B: "STORAGE_ERROR",
    0x10C: "FOLDER_NOT_EMPTY", 0x10D: "INVALID_MOVE",
}

FLAG_OVERWRITE, FLAG_RESUME, FLAG_RECURSIVE = 0x01, 0x02, 0x04
KIND_FILE, KIND_FOLDER = 1, 2                                         # 5.3

STAGING_PREFIX = ".portus-ref-upload-"   # begins with "." : reserved for the server (5.1 r7)

MISBEHAVIOURS = ("wrong-digest", "short-download", "extra-data", "hostile-names",
                 "refuse-hello", "close-before-hello", "drop-download")


def frame(ftype, payload=b""):
    return struct.pack(">BI", ftype, len(payload)) + payload


def pack_name(text):
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def esc(value):
    """Escape text or bytes taken from the peer or the disk for a log line (8 r5)."""
    if isinstance(value, (bytes, bytearray)):
        return "hex:" + bytes(value).hex()
    out = []
    for ch in value:
        cp = ord(ch)
        if 0x20 <= cp < 0x7F and ch not in '"\\':
            out.append(ch)
        elif cp <= 0xFFFF:
            out.append("\\u%04x" % cp)
        else:
            out.append("\\U%08x" % cp)
    return '"' + "".join(out) + '"'


def nfc(text):
    return unicodedata.normalize("NFC", text)


# --------------------------------------------------------------------------
# Output: VIOLATION / NOTE (stdout + record file), LOG (stderr)
# --------------------------------------------------------------------------

class Recorder(object):
    def __init__(self, record_path, quiet):
        self.lock = threading.Lock()
        self.quiet = quiet
        self.record = open(record_path, "a", encoding="utf-8") if record_path else None

    def _judgement(self, word, kind, section, conn, detail):
        who = "conn=%s user=%s" % (conn.cid, conn.principal or "-") if conn is not None else "conn=- user=-"
        line = "%s kind=%s section=%s %s detail=%s" % (word, kind, section, who, detail)
        with self.lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
            if self.record:
                self.record.write(line + "\n")
                self.record.flush()

    def violation(self, kind, section, conn, detail):
        self._judgement("VIOLATION", kind, section, conn, detail)

    def note(self, kind, section, conn, detail):
        self._judgement("NOTE", kind, section, conn, detail)

    def log(self, text, conn=None):
        if self.quiet:
            return
        prefix = "LOG conn=%s user=%s " % (conn.cid, conn.principal or "-") if conn is not None else "LOG "
        with self.lock:
            sys.stderr.write(prefix + text + "\n")
            sys.stderr.flush()


# --------------------------------------------------------------------------
# Names (5.1)
# --------------------------------------------------------------------------

def forbidden_code_point(cp):
    """5.1 r5, exactly the listed code points."""
    return (cp <= 0x1F or 0x7F <= cp <= 0x9F or cp in (0x2028, 0x2029)
            or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069
            or cp in (0x200B, 0x2060, 0xFEFF))


_WINDOWS_DEVICES = set(["CON", "PRN", "AUX", "NUL"] + ["COM%d" % i for i in range(1, 10)]
                       + ["LPT%d" % i for i in range(1, 10)])


def broken_validity_rule(name, max_name_bytes, fs_name_max):
    """Return None for a valid name, else (rule number, reason).  `name` is NFC text."""
    raw = name.encode("utf-8")
    if len(raw) > max_name_bytes:
        return 4, "%d bytes in NFC, limit %d" % (len(raw), max_name_bytes)
    for ch in name:
        if forbidden_code_point(ord(ch)):
            return 5, "contains U+%04X" % ord(ch)
    if "/" in name or "\\" in name:
        return 6, "contains a path separator"
    if name.startswith("."):
        return 7, "begins with '.'"
    if len(raw) > fs_name_max:
        return 8, "%d bytes, filesystem limit %d" % (len(raw), fs_name_max)
    if os.name == "nt":
        if any(c in name for c in '<>:"|?*') or name[-1] in ". " \
                or name.split(".")[0].upper() in _WINDOWS_DEVICES:
            return 8, "not an ordinary file name on Windows"
    return None


def broken_path_rule(path, max_name_bytes, fs_name_max):
    """Return None for a valid path (5.2 r4-r7), else (rule, reason).  `path` is NFC text."""
    segments = path.split("/")
    if any(seg == "" for seg in segments):
        return "5.2 rule 4", "has an empty segment"
    for seg in segments:
        broken = broken_validity_rule(seg, max_name_bytes, fs_name_max)
        if broken:
            return "5.2 rule 5 (5.1 rule %d)" % broken[0], "segment %s: %s" % (esc(seg), broken[1])
    if len(segments) > PATH_SEGMENTS_MAX:
        return "5.2 rule 6", "%d segments, limit %d" % (len(segments), PATH_SEGMENTS_MAX)
    if len(path.encode("utf-8")) > PATH_SYNTAX_MAX:
        return "5.2 rule 6", "%d bytes in NFC, limit %d" % (len(path.encode("utf-8")), PATH_SYNTAX_MAX)
    return None


class Malformed(Exception):
    def __init__(self, section, kind, detail):
        Exception.__init__(self, detail)
        self.section, self.kind, self.detail = section, kind, detail


class Payload(object):
    """Strict parser for one payload (4 r3, 5)."""

    def __init__(self, data, type_name):
        self.data, self.pos, self.type_name = data, 0, type_name

    def _take(self, n, field):
        if self.pos + n > len(self.data):
            raise Malformed("4 rule 3", "payload-layout",
                            "%s payload ends inside field %s" % (self.type_name, field))
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u8(self, field):
        return self._take(1, field)[0]

    def u16(self, field):
        return struct.unpack(">H", self._take(2, field))[0]

    def u64(self, field):
        value = struct.unpack(">Q", self._take(8, field))[0]
        if value > U64_LIMIT:
            raise Malformed("2", "u64-too-large",
                            "%s field %s = 0x%016x exceeds 2^63-1" % (self.type_name, field, value))
        return value

    def name(self, field, allow_empty=False):
        length = self.u16(field + ".length")
        if length > NAME_SYNTAX_MAX:
            raise Malformed("5.1 rule 2", "name-too-long",
                            "%s field %s has length %d > 1024" % (self.type_name, field, length))
        if length == 0 and not allow_empty:
            raise Malformed("5.1 rule 3", "name-empty",
                            "%s field %s has length 0" % (self.type_name, field))
        raw = self._take(length, field)
        try:
            return bytes(raw).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise Malformed("5.1 rule 1", "name-bad-utf8",
                            "%s field %s is not well-formed UTF-8: %s" % (self.type_name, field, esc(raw)))

    def path(self, field, allow_empty=False):
        length = self.u16(field + ".length")
        if length > PATH_SYNTAX_MAX:
            raise Malformed("5.2 rule 2", "path-too-long",
                            "%s field %s has length %d > 4096" % (self.type_name, field, length))
        if length == 0 and not allow_empty:
            raise Malformed("5.2 rule 3", "path-empty",
                            "%s field %s has length 0" % (self.type_name, field))
        raw = self._take(length, field)
        try:
            return bytes(raw).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise Malformed("5.2 rule 1", "path-bad-utf8",
                            "%s field %s is not well-formed UTF-8: %s" % (self.type_name, field, esc(raw)))

    def flags(self, field, allowed):
        value = self.u8(field)
        if value & ~allowed:
            raise Malformed("5.3", "undefined-flag",
                            "%s flags = 0x%02x, defined bits are 0x%02x" % (self.type_name, value, allowed))
        return value

    def end(self):
        if self.pos != len(self.data):
            raise Malformed("4 rule 3", "payload-layout",
                            "%s payload has %d trailing byte(s)" % (self.type_name, len(self.data) - self.pos))


# --------------------------------------------------------------------------
# Exceptions used for control flow inside a connection
# --------------------------------------------------------------------------

class Timeout(Exception):
    pass


class PeerClosed(Exception):
    def __init__(self, clean):
        Exception.__init__(self)
        self.clean = clean


class Fatal(Exception):
    """Send ERROR with fatal=1 (unless silent) and close."""

    def __init__(self, code, reason, silent=False):
        Exception.__init__(self, reason)
        self.code, self.reason, self.silent = code, reason, silent


class ReqError(Exception):
    """A request error answered with fatal=0."""

    def __init__(self, code, reason):
        Exception.__init__(self, reason)
        self.code, self.reason = code, reason


# --------------------------------------------------------------------------
# Shares and storage
# --------------------------------------------------------------------------

class Share(object):
    def __init__(self, name, path, writable):
        self.name = name
        self.path = path
        self.writable = writable
        self.capacity = 0
        try:
            self.fs_name_max = os.pathconf(path, "PC_NAME_MAX")
        except (OSError, ValueError, AttributeError):
            self.fs_name_max = 255


def room_needed(size, replaced_size):
    """7.6 r2: what an upload adds to its share."""
    return size if replaced_size is None else max(0, size - replaced_size)


class Upload(object):
    def __init__(self, principal, share, name, size, overwrite, staging):
        self.principal, self.share, self.name, self.size = principal, share, name, size
        self.overwrite = overwrite
        self.staging = staging
        self.fh = None
        self.received = 0
        self.start_offset = 0
        self.hasher = hashlib.sha256()
        self.expires = 0.0


def is_folder(st):
    """5.2 r10: a folder itself.  On Windows a junction (or any other reparse point) on a
    directory is reported by lstat as a directory, and entering it leaves the share; it is a
    link here, never a folder."""
    if not stat.S_ISDIR(st.st_mode):
        return False
    return not getattr(st, "st_file_attributes", 0) & 0x400        # FILE_ATTRIBUTE_REPARSE_POINT


def remove_tree(folder):
    """7.4 DELETE r3: everything in `folder`, at any depth, then `folder`.  Links are removed,
    never followed; so are junctions, by removing the junction itself.  Returns the number of
    non-folder entries removed."""
    count = 0
    with os.scandir(folder) as it:
        entries = list(it)
    for entry in entries:
        st = entry.stat(follow_symlinks=False)
        if is_folder(st):
            count += remove_tree(entry.path)
        elif stat.S_ISDIR(st.st_mode):
            os.rmdir(entry.path)                                        # a junction: the link goes, not its target
            count += 1
        else:
            os.unlink(entry.path)
            count += 1
    os.rmdir(folder)
    return count


def inside(folder, st, top):
    """7.4 RENAME r2 as the filesystem sees it: is the entry `st` `folder` or a folder above it,
    below `top`?"""
    while True:
        fst = os.lstat(folder)
        if (fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino):
            return True
        if os.path.samefile(folder, top):
            return False
        folder = os.path.dirname(folder)


class Server(object):
    def __init__(self, args, recorder):
        self.rec = recorder
        self.args = args
        self.lock = threading.RLock()          # guards everything below and all metadata changes
        self.shares = {}
        self.active = {}                       # (share name, file name) -> Upload   (7.6 r1 BUSY)
        self.partials = {}                     # (principal, share name, file name) -> Upload (7.6 r9)
        self.conn_count = {}
        self.hidden_reported = set()           # (share name, disk name)             (5.1 r11)
        self.tainted = set()                   # misbehaviour bookkeeping, see op_download
        self.next_cid = 0
        self.misbehave = set(args.misbehave or [])
        self.max_name_bytes = args.max_name_bytes
        self.max_file_size = args.max_file_size
        self.idle_seconds = args.idle_seconds
        self.hello_seconds = args.hello_seconds
        self.frame_seconds = args.frame_seconds
        self.stall_seconds = args.stall_seconds
        self.min_rate = args.min_rate
        self.rate_window = args.rate_window
        self.max_connections = args.max_connections
        self.partial_seconds = args.partial_seconds
        self.tls = None
        self.authorized = None

    # ---- names on disk ---------------------------------------------------

    def hidden_reason(self, share, disk_name):
        """Why a directory entry does not exist for the protocol (5.1 r11); None if it does.
        Names beginning with '.' return 'reserved' and are never logged."""
        if disk_name.startswith("."):
            return "reserved"
        try:
            disk_name.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return "name on disk is not UTF-8 (5.1 rule 1)"
        if nfc(disk_name) != disk_name:
            return "name on disk is not in NFC (5.1 rule 11)"
        broken = broken_validity_rule(disk_name, self.max_name_bytes, share.fs_name_max)
        if broken:
            return "5.1 rule %d: %s" % broken
        return None

    def visible_entries(self, share, folder, log_hidden, shown=""):
        """Regular files and folders directly inside `folder` (an absolute path in the share)
        whose names are valid NFC (7, 5.1 r11).  Returns (name, kind, lstat result)."""
        found = []
        with os.scandir(folder) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    kind = KIND_FILE
                elif is_folder(st):
                    kind = KIND_FOLDER
                else:
                    continue                                               # 5.2 r10: links never shown
                reason = self.hidden_reason(share, entry.name)
                if reason is None:
                    found.append((entry.name, kind, st))
                elif reason != "reserved" and log_hidden:
                    key = (share.name, shown + entry.name)
                    with self.lock:
                        fresh = key not in self.hidden_reported
                        self.hidden_reported.add(key)
                    if fresh:
                        self.rec.log("hidden entry in share %s: %s is not listed and cannot be named: %s"
                                     % (esc(share.name), esc(shown + entry.name), reason))
        return found

    def lookup_in(self, share, folder, name):
        """What is stored under a (valid, NFC) name in `folder`.  Returns (kind, lstat result):
        'none'   nothing there
        'file'   a regular file that exists for the protocol
        'folder' a folder that exists for the protocol
        'other'  a symbolic link or other entry (5.2 r10)
        'hidden' the filesystem matched an entry whose own name is not valid NFC (5.1 r11);
                 only possible on a case- or normalization-insensitive filesystem."""
        path = os.path.join(folder, name)
        try:
            st = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return "none", None
        except OSError as exc:
            if exc.errno == errno.ENAMETOOLONG:
                return "none", None
            raise
        if stat.S_ISREG(st.st_mode):
            kind = "file"
        elif is_folder(st):
            kind = "folder"
        else:
            return "other", st
        entries = os.listdir(folder)
        if name in entries:
            return kind, st
        aliases = []
        for entry in entries:
            try:
                est = os.lstat(os.path.join(folder, entry))
            except OSError:
                continue
            if (est.st_dev, est.st_ino) == (st.st_dev, st.st_ino):
                aliases.append(entry)
        if not aliases:
            return "none", None
        if any(self.hidden_reason(share, a) is None for a in aliases):
            return kind, st
        return "hidden", st

    def resolve(self, share, path):
        """5.2 r10: one segment at a time from the share's folder.  Returns
        (parent, name, kind, lstat result); parent is None when the folder that would hold the
        last segment does not exist for the protocol, and kind is then 'none'."""
        segments = path.split("/")
        folder = share.path
        for seg in segments[:-1]:
            kind, _ = self.lookup_in(share, folder, seg)
            if kind != "folder":
                return None, segments[-1], "none", None
            folder = os.path.join(folder, seg)
        kind, st = self.lookup_in(share, folder, segments[-1])
        return folder, segments[-1], kind, st

    def lookup(self, share, path):
        """resolve() without the parent: 'none' also when the parent is missing."""
        _, _, kind, st = self.resolve(share, path)
        return kind, st

    def used_locked(self, share):
        """7.2 `used`: stored files that exist for the protocol, plus reservations (7.6 r2, r9)."""
        return self.used_without(share, None)

    def used_without(self, share, skipped):
        """`used`, leaving out the reservation of one upload.  7.6 r2: an upload approved with
        OVERWRITE reserves its size less the file it will replace, while that file is there."""
        # 7.2: every regular file in the share at any depth counts, shown by the protocol or
        # not; links are not followed.  This server's own staging files are reservations,
        # counted below at their full size.
        total = 0
        for top, dirs, files in os.walk(share.path, followlinks=False):
            entered = []
            for sub in dirs:                                            # nor junctions (5.2 r10)
                try:
                    if is_folder(os.lstat(os.path.join(top, sub))):
                        entered.append(sub)
                except OSError:
                    pass
            dirs[:] = entered
            for f in files:
                if top == share.path and f.startswith(STAGING_PREFIX):
                    continue
                try:
                    st = os.lstat(os.path.join(top, f))
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
        for up in list(self.active.values()) + list(self.partials.values()):
            if up.share is share and up is not skipped:
                replaced = None
                if up.overwrite:
                    kind, st = self.lookup(share, up.name)
                    replaced = st.st_size if kind == "file" else None
                total += room_needed(up.size, replaced)
        return total

    # ---- uploads ---------------------------------------------------------

    def discard_upload(self, up):
        if up.fh is not None:
            try:
                up.fh.close()
            except OSError:
                pass
            up.fh = None
        try:
            os.unlink(up.staging)
        except OSError:
            pass

    def sweep_partials(self):
        while True:
            time.sleep(min(1.0, max(0.05, self.partial_seconds / 4.0)))
            now = time.monotonic()
            with self.lock:
                for key, up in list(self.partials.items()):
                    if up.expires <= now:
                        del self.partials[key]
                        self.discard_upload(up)
                        self.rec.log("partial upload of %s in share %s by %s discarded after %ss (7.6 rule 9)"
                                     % (esc(up.name), esc(up.share.name), esc(up.principal),
                                        self.partial_seconds))


# --------------------------------------------------------------------------
# TLS identity helpers (section 3)
# --------------------------------------------------------------------------

def _der_item(buf, pos):
    """Return (tag, content start, content end) of the DER item at pos."""
    tag = buf[pos]
    first = buf[pos + 1]
    if first & 0x80:
        n = first & 0x7F
        length = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
        start = pos + 2 + n
    else:
        length = first
        start = pos + 2
    return tag, start, start + length


def key_fingerprint(cert_der):
    """3 item 8: the SHA-256 of the certificate's DER SubjectPublicKeyInfo, or None if the
    certificate cannot be read."""
    try:
        _, c_start, _ = _der_item(cert_der, 0)            # Certificate
        _, t_start, t_end = _der_item(cert_der, c_start)  # tbsCertificate
        pos = t_start
        fields = []
        while pos < t_end:
            tag, start, end = _der_item(cert_der, pos)
            fields.append((tag, pos, start, end))
            pos = end
        if fields and fields[0][0] == 0xA0:               # explicit version
            fields = fields[1:]
        _, spki_pos, _, spki_end = fields[5]              # serial, sigalg, issuer, validity, subject, SPKI
        return hashlib.sha256(cert_der[spki_pos:spki_end]).digest()
    except (IndexError, ValueError):
        return None


FINGERPRINT = re.compile(r"SHA256:([A-Za-z0-9+/]{43})\Z")


def show_fingerprint(digest):
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_fingerprint(token):
    """3 item 8: `SHA256:` and 43 characters of unpadded base64, and no other form."""
    match = FINGERPRINT.match(token)
    if match is None:
        return None
    try:
        raw = base64.b64decode(match.group(1) + "=", validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    return raw if len(raw) == 32 and show_fingerprint(raw) == token else None


class Authorized(object):
    """The --authorized file: one 'fingerprint user' per line; re-read when it changes so a
    removed key is noticed while its owner is connected (ACCESS_REVOKED)."""

    def __init__(self, path, recorder):
        self.path, self.rec = path, recorder
        self.lock = threading.Lock()
        self.stamp = None
        self.entries = {}
        self.reload()

    def reload(self):
        with self.lock:
            try:
                st = os.stat(self.path)
                stamp = (st.st_mtime_ns, st.st_size)
                if stamp == self.stamp:
                    return
                entries = {}
                with open(self.path, "r", encoding="utf-8") as fh:
                    for number, line in enumerate(fh, 1):
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split()
                        digest = parse_fingerprint(parts[0]) if len(parts) == 2 else None
                        if digest is None:
                            self.rec.log("authorized file line %d ignored: expected 'SHA256:<43 base64 characters> user' "
                                         "(3 item 8)" % number)
                            continue
                        entries[digest] = parts[1]
                self.entries, self.stamp = entries, stamp
            except OSError as exc:
                self.rec.log("authorized file unreadable (%s); keeping the previous list" % exc)

    def user_for(self, fingerprint):
        self.reload()
        with self.lock:
            return self.entries.get(fingerprint)


# --------------------------------------------------------------------------
# One connection
# --------------------------------------------------------------------------

class Conn(object):
    def __init__(self, server, sock, addr, cid):
        self.server, self.rec = server, server.rec
        self.sock, self.addr, self.cid = sock, addr, cid
        self.principal = None
        self.counted = False
        self.fingerprint = None
        self.revocation_checked = 0.0
        self.buf = bytearray()
        self.eof = False
        self.eof_clean = True
        self.in_frame = False
        self.frame_deadline = 0.0
        self.state = "AWAIT_HELLO"
        self.upload = None
        self.early_reported = False
        self.poisoned = None        # set by a misbehaviour after which the client MUST close

    # ---- byte stream -----------------------------------------------------

    def _recv(self, timeout):
        if self.eof:
            raise PeerClosed(self.eof_clean)
        if timeout <= 0:
            raise Timeout()
        end = time.monotonic() + timeout
        while True:
            # Waiting is done in short turns so that a revoked key is noticed while idle.
            self.check_revocation(now=False)
            left = end - time.monotonic()
            if left <= 0:
                raise Timeout()
            self.sock.settimeout(min(left, REVOCATION_POLL))
            try:
                data = self.sock.recv(65536)
                break
            except socket.timeout:
                continue
            except OSError as exc:
                if ssl is not None and isinstance(exc, (ssl.SSLWantReadError, ssl.SSLWantWriteError)):
                    continue
                self.eof, self.eof_clean = True, False
                raise PeerClosed(False)
        if not data:
            self.eof, self.eof_clean = True, True
            raise PeerClosed(True)
        self.buf += data

    def poll(self):
        """Take whatever the client has already sent, without waiting."""
        if self.eof:
            return
        self.sock.settimeout(0)
        try:
            data = self.sock.recv(65536)
        except (BlockingIOError, InterruptedError, socket.timeout):
            return
        except OSError as exc:
            if ssl is not None and isinstance(exc, (ssl.SSLWantReadError, ssl.SSLWantWriteError)):
                return
            self.eof, self.eof_clean = True, False
            return
        if not data:
            self.eof, self.eof_clean = True, True
        else:
            self.buf += data

    def read_exact(self, n, deadline):
        while len(self.buf) < n:
            self._recv(deadline - time.monotonic())
        chunk = bytes(self.buf[:n])
        del self.buf[:n]
        return chunk

    def send(self, data):
        view = memoryview(data)
        while len(view):
            self.sock.settimeout(self.server.stall_seconds)
            try:
                sent = self.sock.send(view)
            except socket.timeout:
                raise Fatal(E_TIMEOUT, "9: no progress sending for %ss" % self.server.stall_seconds)
            except OSError:
                self.eof, self.eof_clean = True, False
                raise PeerClosed(False)
            view = view[sent:]

    # ---- judging helpers -------------------------------------------------

    def client_fatal(self, code, section, kind, detail, silent=False):
        self.rec.violation(kind, section, self, detail)
        raise Fatal(code, "%s: %s" % (section, detail), silent)

    def check_early(self, context):
        """6.2 r1 / 7.6 r3: anything already received when a response is about to be sent
        was sent before the client could have received that response."""
        if self.early_reported:
            return
        self.poll()
        if not self.buf:
            return
        self.early_reported = True
        first = self.buf[0]
        what = "first byte 0x%02x (%s), %d byte(s) waiting" % (
            first, TYPE_NAMES.get(first, "undefined type"), len(self.buf))
        if context == "HELLO":
            self.rec.note("bytes-before-hello-ok", "6.2 rule 1", self,
                          "client sent more before HELLO_OK: " + what)
        elif context == "UPLOAD" and first in (T_DATA, T_END):
            self.rec.violation("data-before-upload-ok", "7.6 rule 3", self,
                               "client sent DATA/END before the answer to UPLOAD: " + what)
        else:
            self.rec.violation("request-before-response", "6.2 rule 1", self,
                               "client sent more before the complete response to %s: %s" % (context, what))

    def reply(self, data, context):
        self.check_early(context)
        self.send(data)

    def request_error(self, code, reason, context):
        """A non-fatal ERROR (8 r2), with the log entry 8 r5 requires."""
        self.rec.log("ERROR %s fatal=0 answering %s: %s" % (ERROR_NAMES[code], context, reason), self)
        self.reply(frame(T_ERROR, struct.pack(">HB", code, 0)), context)

    # ---- lifecycle -------------------------------------------------------

    def run(self):
        srv = self.server
        self.rec.log("open from %s:%s" % (self.addr[0], self.addr[1]), self)
        keep_partial = True
        try:
            if srv.tls is not None:
                self.tls_handshake()
            else:
                self.attach_principal(srv.args.user)
            # MISBEHAVE close-before-hello ------------------------------------
            if "close-before-hello" in srv.misbehave:
                self.rec.log("MISBEHAVE close-before-hello: closing without reading", self)
                return
            # -----------------------------------------------------------------
            self.await_hello()
            while True:
                self.serve_request()
        except PeerClosed as closed:
            self.describe_end(closed)
            if srv.tls is not None and closed.clean and not self.in_frame:
                try:                       # answer the client's close_notify with ours
                    self.sock.settimeout(1.0)
                    self.sock.unwrap()
                except (OSError, ValueError):
                    pass
        except Fatal as fatal:
            keep_partial = fatal.code == E_TIMEOUT          # 7.6 r9
            self.finish_fatal(fatal)
        except Exception as exc:  # a bug in this server, not in the client
            keep_partial = False
            self.rec.log("INTERNAL failure: %r" % (exc,), self)
            self.finish_fatal(Fatal(E_INTERNAL_ERROR, "internal failure: %r" % (exc,)))
        finally:
            self.end_upload(keep_partial)
            with srv.lock:
                if self.counted:
                    srv.conn_count[self.principal] -= 1
            try:
                self.sock.close()
            except OSError:
                pass
            self.rec.log("closed", self)

    def attach_principal(self, user):
        srv = self.server
        self.principal = user

    def describe_end(self, closed):
        if self.state == "AWAIT_HELLO" and not self.in_frame:
            self.rec.log("connection ended before any HELLO byte", self)
        elif self.in_frame:
            if self.state == "RECEIVING":
                self.rec.log("connection ended inside a frame during an upload (6.2 rule 3: "
                             "closing is how a transfer is abandoned)", self)
            else:
                self.rec.note("eof-inside-frame", "3 item 5", self,
                              "connection ended inside a frame in state %s" % self.state)
        elif self.state == "RECEIVING":
            self.rec.log("connection ended during an upload, between frames (6.2 rule 3)", self)
        elif self.server.tls is not None and not closed.clean:
            self.rec.note("unclean-close", "3 item 5", self,
                          "connection ended without a TLS close_notify")
        else:
            self.rec.log("clean end of connection between frames", self)

    def finish_fatal(self, fatal):
        if fatal.silent:
            self.rec.log("closing without sending anything: %s" % fatal.reason, self)
            return
        self.rec.log("ERROR %s fatal=1: %s" % (ERROR_NAMES[fatal.code], fatal.reason), self)
        try:
            self.send(frame(T_ERROR, struct.pack(">HB", fatal.code, 1)))
        except (Fatal, PeerClosed):
            self.rec.log("the ERROR frame could not be delivered (8 rule 4)", self)
            return
        self.linger()

    def linger(self):
        """Close after a fatal ERROR without destroying it: closing a TCP socket that still
        has unread input sends a reset, which can discard the ERROR in flight.  So stop
        sending, discard (never parse) what the client sends for a moment, then close."""
        sock = self.sock
        try:
            if self.server.tls is not None:
                sock.settimeout(0.5)
                try:
                    sock = sock.unwrap()
                    self.sock = sock
                except (OSError, ValueError):
                    pass
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                return
            deadline = time.monotonic() + 1.0
            drained = 0
            while drained < (8 << 20):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(left)
                data = sock.recv(65536)
                if not data:
                    break
                drained += len(data)
        except OSError:
            pass

    # ---- TLS (section 3) ---------------------------------------------------

    def tls_handshake(self):
        srv = self.server
        raw = self.sock
        raw.settimeout(srv.hello_seconds)
        try:
            tls_sock = srv.tls.wrap_socket(raw, server_side=True, do_handshake_on_connect=False,
                                           suppress_ragged_eofs=False)
            self.sock = tls_sock
            tls_sock.do_handshake()
        except (OSError, ValueError) as exc:
            raise Fatal(0, "3: TLS handshake failed: %s" % (exc,), silent=True)
        version = tls_sock.version()
        if version != "TLSv1.3":
            raise Fatal(0, "3 item 2: negotiated %s, not TLS 1.3" % version, silent=True)
        if tls_sock.selected_alpn_protocol() != ALPN:
            self.rec.violation("alpn-not-portus", "3 item 4", self,
                               "ALPN %r was selected: the client did not offer portus"
                               % (tls_sock.selected_alpn_protocol(),))
            raise Fatal(0, "3 item 4: ALPN portus not selected", silent=True)
        if tls_sock.session_reused:
            self.rec.violation("tls-session-resumed", "3 item 3", self, "the TLS session was resumed")
            raise Fatal(0, "3 item 3: resumed TLS session", silent=True)
        cert = tls_sock.getpeercert(binary_form=True)
        if not cert:
            raise Fatal(0, "3 item 2: no client certificate", silent=True)
        self.fingerprint = key_fingerprint(cert)
        if self.fingerprint is None:
            raise Fatal(0, "3 item 2: the client certificate could not be read", silent=True)
        shown = show_fingerprint(self.fingerprint)
        user = srv.authorized.user_for(self.fingerprint)
        if user is None:
            raise Fatal(0, "3 item 2: client key %s is not in the authorized list" % shown, silent=True)
        self.attach_principal(user)
        self.rec.log("TLS 1.3 up, ALPN portus, client key %s" % shown, self)

    def check_revocation(self, now=True):
        """7, revocation: a connection whose key has left the list is closed within a second, whether
        or not it is asking for anything.  `now` False: at most once per REVOCATION_POLL."""
        if self.server.authorized is None or self.fingerprint is None or self.principal is None:
            return
        if not now and time.monotonic() - self.revocation_checked < REVOCATION_POLL:
            return
        self.revocation_checked = time.monotonic()
        user = self.server.authorized.user_for(self.fingerprint)
        if user != self.principal:
            reason = "7 (revocation): the key of this connection is no longer authorized for %s" % esc(self.principal)
            # Before a HELLO nothing is sent (6.1 r2); after it, ACCESS_REVOKED.
            raise Fatal(E_ACCESS_REVOKED, reason, silent=self.state == "AWAIT_HELLO")

    # ---- handshake (6.1) -------------------------------------------------

    def await_hello(self):
        srv = self.server
        deadline = time.monotonic() + srv.hello_seconds
        magic_ok = False
        try:
            # 6.1 r2: each part is judged as soon as it has arrived; anything wrong before the
            # magic is right is closed without a word.
            first = self.read_exact(1, deadline)
            self.in_frame = True
            if first[0] != T_HELLO:
                self.client_fatal(0, "6.1 rule 1", "first-frame-not-hello",
                                  "first byte is 0x%02x, not HELLO (0x10)" % first[0], silent=True)
            length = struct.unpack(">I", self.read_exact(4, deadline))[0]
            if length < 8 or length > MAX_PAYLOAD:
                self.client_fatal(0, "6.1 rule 2", "hello-bad-length",
                                  "HELLO length %d is not between 8 and %d" % (length, MAX_PAYLOAD),
                                  silent=True)
            magic = self.read_exact(4, deadline)
            if magic != MAGIC:
                self.client_fatal(0, "6.1 rule 1", "hello-bad-magic",
                                  "HELLO magic is %s, not 50525453" % magic.hex(), silent=True)
            magic_ok = True
            rest = self.read_exact(length - 4, deadline)
        except Timeout:
            self.rec.note("timeout-hello", "9", self,
                          "no complete HELLO within %ss of connecting" % srv.hello_seconds)
            if magic_ok:
                raise Fatal(E_TIMEOUT, "9: HELLO not complete within %ss" % srv.hello_seconds)
            # Ambiguity: 9 says TIMEOUT "where it can", 6.1 r2 says send nothing before a
            # correct magic.  6.1 r2 "comes before every rule", so: silent.
            raise Fatal(0, "9: nothing recognisable as HELLO within %ss" % srv.hello_seconds, silent=True)
        self.in_frame = False
        min_version, max_version = struct.unpack(">HH", rest[:4])
        if length > 8:
            self.rec.log("HELLO carries %d byte(s) after max_version, ignored (6.1 rule 3)" % (length - 8), self)

        # MISBEHAVE refuse-hello ------------------------------------------------
        if "refuse-hello" in srv.misbehave:
            raise Fatal(E_TOO_MANY_CONNECTIONS, "MISBEHAVE refuse-hello")
        # -----------------------------------------------------------------------

        if min_version > max_version:
            self.client_fatal(E_MALFORMED_FRAME, "6.1 rule 1", "hello-versions-reversed",
                              "HELLO min_version %d > max_version %d" % (min_version, max_version))
        # 6.1 r4: in this order. A client of another version is told so even at the limit.
        if not (min_version <= VERSION <= max_version):
            self.rec.note("no-common-version", "6.1 rule 4", self,
                          "HELLO offers versions %d to %d, which exclude 1" % (min_version, max_version))
            raise Fatal(E_UNSUPPORTED_VERSION, "6.1 rule 4: client range %d..%d excludes version 1"
                        % (min_version, max_version))
        # 9: a connection counts toward its principal's limit from its HELLO until it closes.
        with srv.lock:
            open_now = srv.conn_count.get(self.principal, 0)
            if open_now < srv.max_connections:
                srv.conn_count[self.principal] = open_now + 1
                self.counted = True
        if not self.counted:
            self.rec.note("over-connection-limit", "9", self,
                          "more than %d connections for this principal" % srv.max_connections)
            raise Fatal(E_TOO_MANY_CONNECTIONS, "9: principal %s already has %d connections"
                        % (esc(self.principal), srv.max_connections))
        self.early_reported = False
        self.reply(frame(T_HELLO_OK, struct.pack(">HHHQ", VERSION, srv.max_name_bytes,
                                                 srv.idle_seconds, srv.max_file_size)), "HELLO")
        self.state = "READY"

    # ---- frames ----------------------------------------------------------

    def read_header(self, wait, timeout_reason, timeout_kind):
        """Wait up to `wait` seconds for the first byte of a frame, then read its header
        within the per-frame limit (9)."""
        self.in_frame = False
        if not self.buf:
            try:
                self._recv(wait)
            except Timeout:
                if timeout_kind:
                    self.rec.note(timeout_kind, "9", self, timeout_reason)
                raise Fatal(E_TIMEOUT, "9: " + timeout_reason)
        self.in_frame = True
        self.frame_deadline = time.monotonic() + self.server.frame_seconds
        ftype, length = struct.unpack(">BI", self.read_frame_bytes(5))
        return ftype, length

    def read_frame_bytes(self, n):
        try:
            return self.read_exact(n, self.frame_deadline)
        except Timeout:
            self.rec.note("timeout-frame", "9", self,
                          "a frame was not complete %ss after its first byte" % self.server.frame_seconds)
            raise Fatal(E_TIMEOUT, "9: frame not complete within %ss of its first byte"
                        % self.server.frame_seconds)

    def serve_request(self):
        srv = self.server
        ftype, length = self.read_header(
            srv.idle_seconds, "no request for %ss in READY (idle_timeout_s)" % srv.idle_seconds, None)
        self.early_reported = False
        tname = TYPE_NAMES.get(ftype, "undefined")

        if self.poisoned:
            # Only reachable after a misbehaviour switch made this server break the protocol.
            self.rec.violation("continued-after-protocol-failure", "7.5 rule 5 / 6.3", self,
                               "client sent frame type 0x%02x on a connection where %s; it MUST "
                               "close the connection" % (ftype, self.poisoned))
            raise Fatal(0, "client kept using a connection it had to close", silent=True)

        # 4 r5: length first, then type and state, both from the header alone.
        if length > MAX_PAYLOAD:
            self.client_fatal(E_FRAME_TOO_LARGE, "4 rule 1", "frame-too-large",
                              "frame type 0x%02x announces length %d > %d" % (ftype, length, MAX_PAYLOAD))
        if ftype not in REQUESTS:
            if ftype not in TYPE_NAMES:
                kind, why = "undefined-frame-type", "is not defined in this protocol"
            elif ftype in SERVER_ONLY:
                kind, why = "server-only-frame", "is sent only by a server"
            elif ftype == T_HELLO:
                kind, why = "second-hello", "is allowed only as the first frame"
            else:
                kind, why = "data-outside-transfer", "is allowed only during an upload"
            self.client_fatal(E_UNEXPECTED_FRAME, "4 rule 4 / 6.3", kind,
                              "frame type 0x%02x (%s) in READY %s" % (ftype, tname, why))
        low, high = LAYOUT_BOUNDS[ftype]
        if not (low <= length <= high):
            self.client_fatal(E_MALFORMED_FRAME, "4 rule 3", "payload-layout",
                              "%s with length %d; its layout allows %d to %d" % (tname, length, low, high))
        payload = self.read_frame_bytes(length)
        self.in_frame = False
        p = Payload(payload, tname)
        try:
            if ftype == T_LIST:
                fields = (p.name("share"), p.path("folder", allow_empty=True),
                          p.name("after", allow_empty=True), p.u16("limit"))
            elif ftype == T_DELETE:
                fields = (p.name("share"), p.path("path"), p.flags("flags", FLAG_RECURSIVE))
            elif ftype == T_RENAME:
                fields = (p.name("share"), p.path("from"), p.path("to"), p.flags("flags", FLAG_OVERWRITE))
            elif ftype == T_MKDIR:
                fields = (p.name("share"), p.path("path"))
            elif ftype == T_DOWNLOAD:
                fields = (p.name("share"), p.path("path"), p.u64("offset"))
            elif ftype == T_UPLOAD:
                fields = (p.name("share"), p.path("path"), p.u64("size"),
                          p.flags("flags", FLAG_OVERWRITE | FLAG_RESUME))
            else:
                fields = ()
            p.end()
        except Malformed as bad:
            self.client_fatal(E_MALFORMED_FRAME, bad.section, bad.kind, bad.detail)

        self.check_revocation()

        handler = {T_PING: self.op_ping, T_LIST_SHARES: self.op_list_shares, T_LIST: self.op_list,
                   T_DELETE: self.op_delete, T_RENAME: self.op_rename, T_MKDIR: self.op_mkdir,
                   T_DOWNLOAD: self.op_download,
                   T_UPLOAD: self.op_upload}[ftype]
        try:
            handler(*fields)
        except ReqError as err:
            self.request_error(err.code, err.reason, tname)
        except OSError as exc:
            if self.state == "RECEIVING" or isinstance(exc, socket.timeout):
                raise
            self.request_error(E_STORAGE_ERROR, "filesystem failure: %s" % (exc,), tname)

    # ---- checks common to every operation (7) ------------------------------

    def normalized(self, raw, field):
        """5.1 r9 for the server, 5.1 r10 for judging the client."""
        text = nfc(raw)
        if text != raw:
            self.rec.note("name-not-nfc", "5.1 rule 10", self,
                          "field %s was sent not in NFC: %s" % (field, esc(raw)))
        return text

    def authorize(self, share_raw, writing, file_names):
        srv = self.server
        share = srv.shares.get(self.normalized(share_raw, "share"))
        if share is None:                                          # 7 check 1
            raise ReqError(E_ACCESS_DENIED, "no share %s for this principal" % esc(share_raw))
        if writing and not share.writable:                         # 7 check 2
            raise ReqError(E_READ_ONLY, "share %s is read-only" % esc(share.name))
        clean = []
        for field, raw in file_names:                              # 7 check 3: paths, 5.2 r4-r7
            text = self.normalized(raw, field)
            broken = broken_path_rule(text, srv.max_name_bytes, share.fs_name_max) if text else None
            if broken:
                raise ReqError(E_INVALID_NAME, "field %s = %s breaks %s: %s"
                               % (field, esc(text), broken[0], broken[1]))
            clean.append(text)
        return share, clean

    # ---- operations --------------------------------------------------------

    def op_ping(self):
        self.reply(frame(T_PONG), "PING")

    def op_list_shares(self):
        srv = self.server
        parts = []
        with srv.lock:
            for share in sorted(srv.shares.values(), key=lambda s: s.name.encode("utf-8")):
                parts.append(pack_name(share.name) + struct.pack(
                    ">BQQ", 2 if share.writable else 1, share.capacity, srv.used_locked(share)))
        self.reply(frame(T_SHARES, struct.pack(">H", len(parts)) + b"".join(parts)), "LIST_SHARES")

    def op_list(self, share_raw, folder_raw, after_raw, limit):
        srv = self.server
        share, (folder,) = self.authorize(share_raw, False, [("folder", folder_raw)])
        after = self.normalized(after_raw, "after").encode("utf-8")       # 5.1 r13
        if folder:
            parent, name, kind, _ = srv.resolve(share, folder)
            if kind != "folder":                                           # 7.3
                raise ReqError(E_NOT_FOUND, "folder %s in share %s is %s" % (esc(folder), esc(share.name), kind))
            where = os.path.join(parent, name)
        else:
            where = share.path
        entries = [(name.encode("utf-8"), kind, st.st_size if kind == KIND_FILE else 0, st.st_mtime_ns // 1000000)
                   for name, kind, st in srv.visible_entries(share, where, True, folder + "/" if folder else "")]

        # MISBEHAVE hostile-names ---------------------------------------------
        if "hostile-names" in srv.misbehave:
            for hostile in ("\x1b[2J\x1b[31mesc.txt", "line\nbreak.txt", "\u202egpj.exe", "../x"):
                entries.append((hostile.encode("utf-8"), KIND_FILE, 0, 0))
        # ---------------------------------------------------------------------

        entries.sort(key=lambda e: e[0])                                   # 7.3 r1
        entries = [e for e in entries if e[0] > after]                     # 7.3 r2
        room = MAX_PAYLOAD - 3
        chosen = []
        for raw, kind, size, mtime in entries:
            cost = 2 + len(raw) + 1 + 16
            if cost > room or (limit and len(chosen) >= limit):            # 7.3 r3
                break
            chosen.append(struct.pack(">H", len(raw)) + raw + struct.pack(">BQq", kind, size, mtime))
            room -= cost
        more = 1 if len(chosen) < len(entries) else 0                      # 7.3 r4
        self.reply(frame(T_LIST_PAGE, struct.pack(">BH", more, len(chosen)) + b"".join(chosen)), "LIST")

    def op_delete(self, share_raw, path_raw, flags):
        srv = self.server
        share, (path,) = self.authorize(share_raw, True, [("path", path_raw)])
        with srv.lock:
            parent, name, kind, _ = srv.resolve(share, path)
            if kind not in ("file", "folder"):                             # 7.4 DELETE r1
                raise ReqError(E_NOT_FOUND, "%s in share %s is %s" % (esc(path), esc(share.name), kind))
            target = os.path.join(parent, name)
            if kind == "file":
                os.unlink(target)
            elif not os.listdir(target):
                os.rmdir(target)
            elif not flags & FLAG_RECURSIVE:                               # 7.4 DELETE r2
                raise ReqError(E_FOLDER_NOT_EMPTY, "folder %s is not empty" % esc(path))
            else:
                files = remove_tree(target)                                # 7.4 DELETE r3
                self.rec.log("deleted folder %s in share %s with %d file(s) in it"
                             % (esc(path), esc(share.name), files), self)
        self.reply(frame(T_OK), "DELETE")

    def op_mkdir(self, share_raw, path_raw):
        srv = self.server
        share, (path,) = self.authorize(share_raw, True, [("path", path_raw)])
        with srv.lock:
            parent, name, kind, _ = srv.resolve(share, path)
            if parent is None:                                             # 7.4 MKDIR r1
                raise ReqError(E_NOT_FOUND, "the folder that would hold %s does not exist" % esc(path))
            if kind in ("file", "folder"):                                 # 7.4 MKDIR r2
                raise ReqError(E_ALREADY_EXISTS, "%s is a %s" % (esc(path), kind))
            if kind != "none":                                             # 7.4 MKDIR r3
                raise ReqError(E_NAME_UNAVAILABLE, "%s is taken by something not shown (%s)" % (esc(path), kind))
            try:
                os.mkdir(os.path.join(parent, name))                       # 7.4 MKDIR r4: atomic
            except FileExistsError:
                again = srv.lookup_in(share, parent, name)[0]
                if again in ("file", "folder"):
                    raise ReqError(E_ALREADY_EXISTS, "%s appeared before the folder was made" % esc(path))
                raise ReqError(E_NAME_UNAVAILABLE, "%s appeared and is not shown" % esc(path))
        self.reply(frame(T_OK), "MKDIR")

    def op_rename(self, share_raw, from_raw, to_raw, flags):
        srv = self.server
        share, (src, dst) = self.authorize(share_raw, True, [("from", from_raw), ("to", to_raw)])
        overwrite = bool(flags & FLAG_OVERWRITE)
        with srv.lock:
            src_parent, src_name, src_kind, src_st = srv.resolve(share, src)
            if src_kind not in ("file", "folder"):                         # 7.4 RENAME r1
                raise ReqError(E_NOT_FOUND, "from %s is %s" % (esc(src), src_kind))
            dst_parent, dst_name, dst_kind, dst_st = srv.resolve(share, dst)
            if dst_parent is None:                                         # 7.4 RENAME r1
                raise ReqError(E_NOT_FOUND, "the folder that would hold to %s does not exist" % esc(dst))
            src_path, dst_path = os.path.join(src_parent, src_name), os.path.join(dst_parent, dst_name)
            if src_kind == "folder" and inside(dst_parent, src_st, share.path):   # 7.4 RENAME r2
                raise ReqError(E_INVALID_MOVE, "to %s is inside from %s" % (esc(dst), esc(src)))
            same = dst_st is not None and (dst_st.st_dev, dst_st.st_ino) == (src_st.st_dev, src_st.st_ino)
            if dst_kind in ("folder", "other", "hidden") and not same:     # 7.4 RENAME r3
                raise ReqError(E_NAME_UNAVAILABLE, "to %s is a folder or something not shown" % esc(dst))
            if dst_kind == "file" and not same and (not overwrite or src_kind == "folder"):   # r4
                raise ReqError(E_ALREADY_EXISTS, "to %s is a file and %s"
                               % (esc(dst), "from is a folder" if overwrite else "OVERWRITE is not set"))
            if same:
                if src_path != dst_path:                                   # 7.4 RENAME r5: spelling
                    os.rename(src_path, dst_path)
            elif src_kind == "folder":
                # 7.4 RENAME r6.  rename(2) would replace an empty folder created at `to` by some
                # other process after the check above; this server's own changes are under the
                # lock, and the standard library has no RENAME_NOREPLACE.
                os.rename(src_path, dst_path)
            elif overwrite:
                try:
                    os.replace(src_path, dst_path)                         # 7.4 RENAME r6: atomic
                except (IsADirectoryError, PermissionError, NotADirectoryError):
                    if srv.lookup_in(share, dst_parent, dst_name)[0] != "file":
                        raise ReqError(E_NAME_UNAVAILABLE, "to %s became something that is not a file"
                                       % esc(dst))
                    raise
            else:
                try:
                    os.link(src_path, dst_path)                            # 7.4 RENAME r7: never replaces
                except FileExistsError:
                    if srv.lookup_in(share, dst_parent, dst_name)[0] == "file":
                        raise ReqError(E_ALREADY_EXISTS, "to %s appeared before the rename" % esc(dst))
                    raise ReqError(E_NAME_UNAVAILABLE, "to %s appeared and is not a file" % esc(dst))
                os.unlink(src_path)
        self.reply(frame(T_OK), "RENAME")

    def op_download(self, share_raw, name_raw, offset):
        srv = self.server
        share, (name,) = self.authorize(share_raw, False, [("path", name_raw)])
        with srv.lock:
            parent, last, kind, _ = srv.resolve(share, name)
            if kind != "file":                                             # 7.5 r1
                raise ReqError(E_NOT_FOUND, "%s in share %s is %s" % (esc(name), esc(share.name), kind))
            path = os.path.join(parent, last)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) \
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(path, flags)                                  # 7.5 r3: opened once
            except (FileNotFoundError, IsADirectoryError):
                raise ReqError(E_NOT_FOUND, "%s vanished" % esc(name))
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ReqError(E_NOT_FOUND, "%s became a symbolic link" % esc(name))
                raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ReqError(E_NOT_FOUND, "%s is not a regular file" % esc(name))
            size = st.st_size                                              # 7.5 r3: size of the open file
            if offset > size:
                raise ReqError(E_INVALID_OFFSET, "offset %d > size %d" % (offset, size))
            mtime = st.st_mtime_ns // 1000000

            taint_key = (self.principal, share.name, name)
            with srv.lock:
                if offset == 0:
                    srv.tainted.discard(taint_key)
                elif taint_key in srv.tainted:
                    # Only reachable with --misbehave wrong-digest.
                    self.rec.violation("resumed-after-digest-mismatch", "7.5 rule 5", self,
                                       "DOWNLOAD of %s from offset %d after a download of it ended with "
                                       "a digest that cannot have matched; no part may be kept"
                                       % (esc(name), offset))

            self.check_early("DOWNLOAD")
            self.send(frame(T_DOWNLOAD_OK, struct.pack(">Qq", size, mtime)))
            try:
                self.stream_download(fd, size, offset, taint_key)
            except OSError as exc:
                # 7.5 r3 / 8 r2: after DOWNLOAD_OK a failure interrupts a transfer, so it is fatal.
                raise Fatal(E_STORAGE_ERROR, "7.5 rule 3: reading %s failed during the download: %s"
                            % (esc(name), exc))
        finally:
            os.close(fd)

    def stream_download(self, fd, size, offset, taint_key):
        srv = self.server
        if True:
            hasher = hashlib.sha256()
            left = offset                                                  # 7.5 r4
            while left:
                chunk = os.read(fd, min(left, 1 << 20))
                if not chunk:
                    raise Fatal(E_STORAGE_ERROR, "7.5 rule 3: file shrank to less than the announced "
                                "%d bytes while being digested" % size)
                hasher.update(chunk)
                left -= len(chunk)

            to_send = size - offset
            # MISBEHAVE short-download / drop-download ---------------------------
            cut = None
            if to_send and ("short-download" in srv.misbehave or "drop-download" in srv.misbehave):
                cut = to_send // 2
            # -------------------------------------------------------------------
            started = time.monotonic()
            sent = 0
            while sent < to_send:
                chunk = os.read(fd, min(to_send - sent, MAX_PAYLOAD))
                if not chunk:
                    raise Fatal(E_STORAGE_ERROR, "7.5 rule 3: file shrank to less than the announced "
                                "%d bytes during the download" % size)
                hasher.update(chunk)
                # MISBEHAVE short-download / drop-download -----------------------
                if cut is not None:
                    if sent + len(chunk) > cut:
                        chunk = chunk[:cut - sent]
                    if chunk:
                        self.send(frame(T_DATA, chunk))
                    sent += len(chunk)
                    if sent >= cut:
                        break
                    continue
                # ---------------------------------------------------------------
                self.check_revocation(now=False)
                self.send(frame(T_DATA, chunk))
                sent += len(chunk)
                elapsed = time.monotonic() - started
                if elapsed >= srv.rate_window and sent / elapsed < srv.min_rate:
                    raise Fatal(E_TIMEOUT, "9: download averaged %.0f B/s over %.0fs, below %d B/s"
                                % (sent / elapsed, elapsed, srv.min_rate))
            digest = hasher.digest()

            # MISBEHAVE (all download switches) --------------------------------------
            if cut is not None:
                while True:                      # finish the true digest of the whole file
                    chunk = os.read(fd, 1 << 20)
                    if not chunk:
                        break
                    hasher.update(chunk)
                digest = hasher.digest()
                if "drop-download" in srv.misbehave:
                    raise Fatal(0, "MISBEHAVE drop-download: closing after %d of %d bytes, no END"
                                % (sent, to_send), silent=True)
                self.rec.log("MISBEHAVE short-download: END after %d of %d bytes" % (sent, to_send), self)
                self.poisoned = "the server sent END before the announced size"
            if "extra-data" in srv.misbehave:
                self.send(frame(T_DATA, b"EXTRA-DATA-EXTRA"))
                self.rec.log("MISBEHAVE extra-data: 16 bytes beyond the announced size", self)
                self.poisoned = "the server sent DATA beyond the announced size"
            if "wrong-digest" in srv.misbehave:
                digest = bytes([digest[0] ^ 0xFF]) + digest[1:]
                self.rec.log("MISBEHAVE wrong-digest", self)
                with srv.lock:
                    srv.tainted.add(taint_key)
            # -----------------------------------------------------------------------

            self.reply(frame(T_END, digest), "DOWNLOAD")

    def op_upload(self, share_raw, name_raw, size, flags):
        srv = self.server
        share, (name,) = self.authorize(share_raw, True, [("path", name_raw)])
        overwrite, resume = bool(flags & FLAG_OVERWRITE), bool(flags & FLAG_RESUME)
        if size > srv.max_file_size:                                       # 7.6 r1, in its order
            raise ReqError(E_FILE_TOO_LARGE, "size %d > max_file_size %d" % (size, srv.max_file_size))
        key = (self.principal, share.name, name)
        with srv.lock:
            parent, _, kind, existing = srv.resolve(share, name)
            if parent is None:                                             # 7.6 r1
                raise ReqError(E_NOT_FOUND, "the folder that would hold %s does not exist" % esc(name))
            if kind in ("folder", "other", "hidden"):
                raise ReqError(E_NAME_UNAVAILABLE, "%s is a folder or something not shown" % esc(name))
            if kind == "file" and not overwrite:
                raise ReqError(E_ALREADY_EXISTS, "%s exists and OVERWRITE is not set" % esc(name))
            if (share.name, name) in srv.active:
                raise ReqError(E_BUSY, "another upload to %s in share %s is in progress"
                               % (esc(name), esc(share.name)))
            kept = srv.partials.get(key)
            reuse = kept if (kept is not None and resume and kept.size == size
                             and os.path.isfile(kept.staging)) else None    # 7.6 r4
            used = srv.used_without(share, kept)
            needed = room_needed(size, existing.st_size if overwrite and kind == "file" else None)
            if share.capacity and used + needed > share.capacity:
                raise ReqError(E_QUOTA_EXCEEDED, "share %s: capacity %d, used %d, size %d, room needed %d"
                               % (esc(share.name), share.capacity, used, size, needed))
            if kept is not None:
                del srv.partials[key]
                if reuse is None:
                    srv.discard_upload(kept)                               # 7.6 r4: discard what is held
            if reuse is not None:
                up = reuse
                up.overwrite = overwrite
            else:
                staging = os.path.join(share.path, STAGING_PREFIX + os.urandom(12).hex())
                fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)
                os.close(fd)
                up = Upload(self.principal, share, name, size, overwrite, staging)
            srv.active[(share.name, name)] = up                            # 7.6 r2: reserved from here
        self.upload = up
        try:
            # Digest what is already held (7.6 r6); section 9 lets the client wait for this.
            up.hasher = hashlib.sha256()
            held = 0
            with open(up.staging, "rb") as existing:
                while held < size:
                    chunk = existing.read(min(1 << 20, size - held))
                    if not chunk:
                        break
                    up.hasher.update(chunk)
                    held += len(chunk)
            up.fh = open(up.staging, "r+b")
            up.fh.truncate(held)
            up.fh.seek(held)
            up.received = up.start_offset = held
        except OSError as exc:
            self.end_upload(False)
            raise ReqError(E_STORAGE_ERROR, "cannot prepare staging file: %s" % (exc,))
        self.reply(frame(T_UPLOAD_OK, struct.pack(">Q", up.received)), "UPLOAD")
        self.state = "RECEIVING"
        self.receive_upload(up)

    def receive_upload(self, up):
        srv = self.server
        started = time.monotonic()
        got = 0
        while True:
            ftype, length = self.read_header(
                srv.stall_seconds, "no progress in an upload for %ss" % srv.stall_seconds, "timeout-transfer")
            tname = TYPE_NAMES.get(ftype, "undefined")
            remaining = up.size - up.received
            if length > MAX_PAYLOAD:
                self.client_fatal(E_FRAME_TOO_LARGE, "4 rule 1", "frame-too-large",
                                  "frame type 0x%02x announces length %d > %d" % (ftype, length, MAX_PAYLOAD))
            if ftype == T_DATA:
                if length == 0:
                    self.client_fatal(E_MALFORMED_FRAME, "4 rule 8", "data-empty", "DATA with length 0")
                if length > remaining:
                    self.client_fatal(E_MALFORMED_FRAME, "6.3 / 7.6 rule 5", "data-beyond-size",
                                      "DATA of %d bytes when %d are still expected" % (length, remaining))
                data = self.read_frame_bytes(length)
                self.in_frame = False
                try:
                    up.fh.write(data)
                except OSError as exc:
                    self.end_upload(False)
                    raise Fatal(E_STORAGE_ERROR, "8 rule 2: write failed during an upload: %s" % (exc,))
                up.hasher.update(data)
                up.received += length
                got += length
                elapsed = time.monotonic() - started
                if elapsed >= srv.rate_window and got / elapsed < srv.min_rate:
                    self.rec.note("timeout-rate", "9", self, "upload averaged %.0f B/s over %.0fs"
                                  % (got / elapsed, elapsed))
                    raise Fatal(E_TIMEOUT, "9: upload averaged %.0f B/s over %.0fs, below %d B/s"
                                % (got / elapsed, elapsed, srv.min_rate))
            elif ftype == T_END:
                if remaining:
                    self.client_fatal(E_MALFORMED_FRAME, "6.3 / 7.6 rule 5", "end-before-size",
                                      "END when %d of %d bytes are still expected" % (remaining, up.size))
                if length != 32:
                    self.client_fatal(E_MALFORMED_FRAME, "4 rule 3", "payload-layout",
                                      "END with length %d, its layout is 32 bytes" % length)
                digest = self.read_frame_bytes(32)
                self.in_frame = False
                break
            else:
                if ftype in REQUESTS:
                    kind, section = "request-during-upload", "6.2 rule 1 / 6.3"
                elif ftype not in TYPE_NAMES:
                    kind, section = "undefined-frame-type", "4 rule 4"
                elif ftype in SERVER_ONLY:
                    kind, section = "server-only-frame", "4 rule 4"
                else:
                    kind, section = "second-hello", "4 rule 4 / 6.3"
                self.client_fatal(E_UNEXPECTED_FRAME, section, kind,
                                  "frame type 0x%02x (%s) in RECEIVING; only DATA and END are allowed"
                                  % (ftype, tname))
        self.early_reported = False
        self.finish_upload(up, digest)

    def finish_upload(self, up, digest):
        srv = self.server
        share, name = up.share, up.name
        self.state = "READY"                    # 6.3: END -> OK or ERROR -> READY
        self.upload = None
        error = None
        with srv.lock:
            srv.active.pop((share.name, name), None)
            try:
                if digest != up.hasher.digest():                           # 7.6 r6
                    if up.start_offset == 0:
                        self.rec.violation("upload-digest-wrong", "7.6 rule 5", self,
                                           "END digest %s is not the SHA-256 of the %d bytes sent for %s"
                                           % (digest.hex(), up.size, esc(name)))
                    else:
                        self.rec.note("resumed-upload-digest-mismatch", "7.6 rule 10", self,
                                      "END digest does not match %d kept + %d new bytes of %s; the "
                                      "client's file probably changed between attempts"
                                      % (up.start_offset, up.size - up.start_offset, esc(name)))
                    error = (E_HASH_MISMATCH, "END digest does not match the content of %s" % esc(name))
                else:
                    up.fh.flush()
                    os.fsync(up.fh.fileno())                               # 7.6 r7 SHOULD
                    up.fh.close()
                    up.fh = None
                    parent, last, kind, existing = srv.resolve(share, name)
                    target = os.path.join(parent, last) if parent is not None else None
                    needed = room_needed(up.size, existing.st_size if up.overwrite and kind == "file" else None)
                    if parent is None:                                     # 7.6 r8, 7
                        error = (E_NOT_FOUND, "the folder that would hold %s is gone" % esc(name))
                    elif kind in ("folder", "other", "hidden"):
                        error = (E_NAME_UNAVAILABLE, "%s was taken by something that is not a file "
                                 "during the upload" % esc(name))
                    elif up.overwrite and share.capacity and srv.used_locked(share) + needed > share.capacity:
                        # 7.6 r2: the file it was to replace is gone, and the whole size has no room.
                        error = (E_QUOTA_EXCEEDED, "the file %s was to replace was deleted or renamed away "
                                 "during the upload; share %s: capacity %d, used %d, room needed %d"
                                 % (esc(name), esc(share.name), share.capacity, srv.used_locked(share), needed))
                    elif up.overwrite:
                        try:
                            os.replace(up.staging, target)                 # atomic (7.6 r7)
                        except (IsADirectoryError, NotADirectoryError, PermissionError):
                            error = (E_NAME_UNAVAILABLE, "%s cannot be replaced" % esc(name))
                    else:
                        try:
                            os.link(up.staging, target)                    # 7.6 r8: never replaces
                            os.unlink(up.staging)
                        except FileExistsError:
                            if srv.lookup_in(share, parent, last)[0] == "file":
                                error = (E_ALREADY_EXISTS, "%s was created during the upload and "
                                         "OVERWRITE is not set" % esc(name))
                            else:
                                error = (E_NAME_UNAVAILABLE, "%s was taken during the upload" % esc(name))
            except OSError as exc:
                error = (E_STORAGE_ERROR, "storing %s failed: %s" % (esc(name), exc))
            if error is not None:
                srv.discard_upload(up)
        if error is not None:
            # Not fatal: the transfer is over, nothing is being interrupted (6.3 says READY).
            self.request_error(error[0], error[1], "UPLOAD (after END)")
        else:
            self.reply(frame(T_OK), "UPLOAD (after END)")

    def end_upload(self, keep):
        """The connection is ending, or the upload failed, while an upload was open (7.6 r9)."""
        up, self.upload = self.upload, None
        if up is None:
            return
        srv = self.server
        with srv.lock:
            srv.active.pop((up.share.name, up.name), None)
            if keep and up.received > 0 and srv.partial_seconds > 0:
                try:
                    up.fh.flush()
                    up.fh.close()
                    up.fh = None
                    up.expires = time.monotonic() + srv.partial_seconds
                    srv.partials[(up.principal, up.share.name, up.name)] = up
                    self.rec.log("kept %d of %d bytes of %s for resume (7.6 rule 9)"
                                 % (up.received, up.size, esc(up.name)), self)
                    return
                except (OSError, AttributeError):
                    pass
            srv.discard_upload(up)
            self.rec.log("discarded the partial upload of %s" % esc(up.name), self)


# --------------------------------------------------------------------------
# Start-up
# --------------------------------------------------------------------------

def fail(message):
    sys.stderr.write("server.py: " + message + "\n")
    sys.exit(2)


def parse_shares(args, server):
    for spec in args.share or []:
        if "=" not in spec:
            fail("--share needs NAME=DIR[:ro], got %r" % spec)
        raw_name, path = spec.split("=", 1)
        writable = True
        if path.endswith(":ro"):
            path, writable = path[:-3], False
        elif path.endswith(":rw"):
            path = path[:-3]
        name = nfc(raw_name)
        raw = name.encode("utf-8")
        if not raw or len(raw) > SHARE_NAME_MAX:                           # 5.1 r12
            fail("share name %r must be 1 to 64 bytes in NFC" % raw_name)
        broken = broken_validity_rule(name, SHARE_NAME_MAX, SHARE_NAME_MAX)  # 5.1 r9: names sent are valid
        if broken:
            fail("share name %r breaks 5.1 rule %d (%s)" % (raw_name, broken[0], broken[1]))
        if name in server.shares:
            fail("share %r given twice" % raw_name)
        if not os.path.isdir(path):
            fail("share directory %r does not exist" % path)
        server.shares[name] = Share(name, os.path.abspath(path), writable)
    if not server.shares:
        fail("at least one --share is required")
    if len(server.shares) > MAX_SHARES:                                    # 7.2
        fail("a principal may not have more than 256 shares")
    for spec in args.capacity or []:
        try:
            raw_name, value = spec.split("=", 1)
            share = server.shares[nfc(raw_name)]
            share.capacity = int(value)
            if not 0 <= share.capacity <= U64_LIMIT:
                raise ValueError
        except (ValueError, KeyError):
            fail("--capacity needs NAME=BYTES for a configured share, got %r" % spec)


def build_tls(args):
    if ssl is None or not getattr(ssl, "HAS_TLSv1_3", False):
        fail("this Python's ssl module has no TLS 1.3 (%s); --tls is unavailable here, use --plain"
             % (getattr(ssl, "OPENSSL_VERSION", "no ssl module"),))
    if not (args.cert and args.key and args.authorized):
        fail("--tls needs --cert, --key and --authorized")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3                           # 3 item 2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    ctx.set_alpn_protocols([ALPN])                                         # 3 item 4
    ctx.options |= ssl.OP_NO_TICKET                                        # 3 item 3
    try:
        ctx.num_tickets = 0
    except (AttributeError, ValueError):
        pass
    ctx.verify_mode = ssl.CERT_REQUIRED                                    # 3 item 2
    if args.client_certs:
        ctx.load_verify_locations(cafile=args.client_certs)
    else:
        sys.stderr.write("server.py: warning: no --client-certs; the standard library cannot accept a "
                         "self-signed client certificate it has not been given, so every client will "
                         "be refused during the TLS handshake\n")
    return ctx


def main():
    ap = argparse.ArgumentParser(description="Strict reference server for the Portus protocol")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--share", action="append", metavar="NAME=DIR[:ro]")
    ap.add_argument("--capacity", action="append", metavar="NAME=BYTES")
    ap.add_argument("--record", metavar="FILE")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--user")
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--authorized")
    ap.add_argument("--client-certs", metavar="PEM",
                    help="certificates the TLS layer accepts from clients (see README)")
    ap.add_argument("--max-file-size", type=int, default=1 << 30)
    ap.add_argument("--idle-seconds", type=int, default=300)
    ap.add_argument("--max-name-bytes", type=int, default=255)
    ap.add_argument("--hello-seconds", type=float, default=10.0)
    ap.add_argument("--frame-seconds", type=float, default=10.0)
    ap.add_argument("--stall-seconds", type=float, default=30.0)
    ap.add_argument("--min-rate", type=float, default=256 * 1024.0, help="bytes per second")
    ap.add_argument("--rate-window", type=float, default=120.0)
    ap.add_argument("--max-connections", type=int, default=8, help="per principal")
    ap.add_argument("--partial-seconds", type=float, default=3600.0,
                    help="how long an interrupted upload is kept for resume (0 = never)")
    ap.add_argument("--misbehave", action="append", choices=MISBEHAVIOURS)
    ap.add_argument("--quiet", action="store_true", help="no LOG lines on stderr")
    args = ap.parse_args()

    if args.plain == args.tls:
        fail("exactly one of --plain / --tls is required")
    if args.plain and not args.user:
        fail("--plain needs --user NAME")
    if args.plain and args.host not in ("127.0.0.1", "::1", "localhost"):
        fail("--plain listens on a loopback address only")
    if not 255 <= args.max_name_bytes <= 1024:                             # 5.1 r4
        fail("--max-name-bytes must be 255 to 1024")
    if not 1 <= args.idle_seconds <= 65535:
        fail("--idle-seconds must fit HELLO_OK's u16 and be at least 1")
    if not 0 <= args.max_file_size <= U64_LIMIT:                           # 2
        fail("--max-file-size must be at most 2^63-1")

    recorder = Recorder(args.record, args.quiet)
    server = Server(args, recorder)
    parse_shares(args, server)
    if args.tls:
        server.tls = build_tls(args)
        server.authorized = Authorized(args.authorized, recorder)

    family = socket.AF_INET6 if ":" in args.host else socket.AF_INET
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.host, args.port))
    listener.listen(128)
    # "\n" on every system: Windows' text mode would write "\r\n", and a program reading the
    # port from this line should not have to know that.
    sys.stdout.reconfigure(newline="\n")
    sys.stdout.write("LISTENING %d\n" % listener.getsockname()[1])
    sys.stdout.flush()

    if server.misbehave:
        recorder.log("MISBEHAVING on purpose: %s" % ", ".join(sorted(server.misbehave)))
    for share in server.shares.values():
        if share.writable:
            for entry in os.listdir(share.path):
                if entry.startswith(STAGING_PREFIX):
                    try:
                        os.unlink(os.path.join(share.path, entry))
                        recorder.log("removed stale staging file %s from share %s" % (esc(entry), esc(share.name)))
                    except OSError:
                        pass
        server.visible_entries(share, share.path, True)                    # 5.1 r11: report at start
    sweeper = threading.Thread(target=server.sweep_partials, daemon=True)
    sweeper.start()

    try:
        while True:
            sock, addr = listener.accept()
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            server.next_cid += 1
            conn = Conn(server, sock, addr, server.next_cid)
            threading.Thread(target=conn.run, daemon=True).start()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
