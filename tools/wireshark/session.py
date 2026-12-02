#!/usr/bin/env python3
"""Drives an unencrypted Portus server (the reference server with --plain) with the client frames of section 11 of docs/protocol.md
(and one MKDIR they need first), for making a packet capture.  Run again, it does the same:
the folder it makes is deleted at the end.  Usage: session.py PORT

One request at a time (6.2.1): the next request is sent only after the whole response to the
last one has been read, frame by frame.  test_session.py checks that."""
import hashlib, os, socket, struct, sys

ERROR, DOWNLOAD_OK, DATA, END = 0x12, 0x31, 0x34, 0x35

REQUESTS = [
    "10 00 00 00 08 50 52 54 53 00 01 00 01",                                              # HELLO
    "22 00 00 00 0d 00 05 66 69 6c 65 73 00 00 00 00 00 00",                               # LIST
    "32 00 00 00 17 00 05 66 69 6c 65 73 00 05 61 2e 74 78 74 00 00 00 00 00 00 00 06 03", # UPLOAD (OVERWRITE|RESUME)
    "34 00 00 00 06 68 65 6c 6c 6f 0a",                                                    # DATA: no response
    "35 00 00 00 20 58 91 b5 b5 22 d5 df 08 6d 0f f0 b1 10 fb d9 d2"
    " 1b b4 fc 71 63 af 34 d0 82 86 a2 e8 46 f6 be 03",                                    # END
    "30 00 00 00 16 00 05 66 69 6c 65 73 00 05 61 2e 74 78 74 00 00 00 00 00 00 00 04",    # DOWNLOAD from 4
    "26 00 00 00 0e 00 05 66 69 6c 65 73 00 05 53 68 6f 77 73",                            # MKDIR Shows (not in section 11)
    "26 00 00 00 1d 00 05 66 69 6c 65 73 00 14 53 68 6f 77 73 2f 46 69 72 65 66 6c 79 20 28 32 30 30 32 29",  # MKDIR
    "22 00 00 00 12 00 05 66 69 6c 65 73 00 05 53 68 6f 77 73 00 00 00 00",                # LIST Shows
    "25 00 00 00 1c 00 05 66 69 6c 65 73 00 05 61 2e 74 78 74 00 0b 53 68 6f 77 73 2f 61 2e 74 78 74 00",  # RENAME into Shows
    "24 00 00 00 0f 00 05 66 69 6c 65 73 00 05 53 68 6f 77 73 00",                         # DELETE: FOLDER_NOT_EMPTY
    "25 00 00 00 1a 00 05 66 69 6c 65 73 00 05 53 68 6f 77 73 00 09 53 68 6f 77 73 2f 4f 6c 64 00",  # INVALID_MOVE
    "24 00 00 00 0f 00 05 66 69 6c 65 73 00 05 53 68 6f 77 73 04",                         # DELETE RECURSIVE
    "25 00 00 00 16 00 05 66 69 6c 65 73 00 05 7a 2e 74 78 74 00 05 62 2e 74 78 74 01",    # RENAME of a missing file
]

def read_exactly(s, count):
    data = b""
    while len(data) < count:
        more = s.recv(count - len(data))
        if not more: raise EOFError("the server closed the connection")
        data += more
    return data

def read_frame(s):
    header = read_exactly(s, 5)
    payload = read_exactly(s, struct.unpack(">I", header[1:])[0])
    print("S", header.hex(" "), payload[:48].hex(" ") + (" ..." if len(payload) > 48 else ""))
    return header[0]

def read_response(s):
    """One whole response: a single frame, except a download, which is DOWNLOAD_OK, DATA frames, END."""
    kind = read_frame(s)
    if kind == DOWNLOAD_OK:
        while kind not in (END, ERROR): kind = read_frame(s)
    return kind

def main():
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    s.settimeout(30.0)
    for frame in REQUESTS:
        data = bytes.fromhex(frame.replace(" ", ""))
        s.sendall(data)
        if data[0] != DATA: read_response(s)
    # A file of several megabytes, so the capture holds DATA frames of 64 KiB, each spread
    # over many TCP segments: what the dissector's reassembly has to get right.
    big = os.urandom(3 * 1024 * 1024 + 123)
    name = b"big.bin"
    upload = struct.pack(">H", 5) + b"files" + struct.pack(">H", len(name)) + name + struct.pack(">QB", len(big), 0x01)
    s.sendall(b"\x32" + struct.pack(">I", len(upload)) + upload)
    if read_response(s) != ERROR:                                              # UPLOAD_OK
        for at in range(0, len(big), 65536):
            chunk = big[at:at + 65536]
            s.sendall(b"\x34" + struct.pack(">I", len(chunk)) + chunk)        # DATA
        s.sendall(b"\x35" + struct.pack(">I", 32) + hashlib.sha256(big).digest())  # END
        read_response(s)                                                       # OK
    s.close()

main()
