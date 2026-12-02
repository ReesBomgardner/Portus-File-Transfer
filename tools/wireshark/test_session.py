#!/usr/bin/env python3
"""Checks that session.py behaves as a conforming client: one request at a time
(docs/protocol.md, 6.2.1).  This stands in for the server, sends every response slowly and
in pieces, and fails if a byte of the next request arrives before the response it is sending
is complete.  Usage: test_session.py [path/to/session.py]"""
import hashlib, os, select, socket, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "session.py")
DIGEST = hashlib.sha256(b"hello\n").digest()
ERROR, DOWNLOAD_OK, DATA, END, OK = 0x12, 0x31, 0x34, 0x35, 0x15

def frame(kind, payload=b""):
    return bytes([kind]) + struct.pack(">I", len(payload)) + payload

# What to answer to each client frame type.  DATA gets no answer.
ANSWERS = {
    0x10: [frame(0x11, bytes.fromhex("000200ff012c0000000040000000"))],               # HELLO_OK
    0x22: [frame(0x23, bytes.fromhex("000000"))],                                       # LIST_PAGE, empty
    0x32: [frame(0x33, struct.pack(">Q", 0))],                                          # UPLOAD_OK
    0x35: [frame(OK)],                                                                  # END -> OK
    0x30: [frame(DOWNLOAD_OK, struct.pack(">QQ", 6, 0)), frame(DATA, b"o\n"), frame(END, DIGEST)],
    0x25: [frame(ERROR, bytes.fromhex("010200"))],                                      # NOT_FOUND
    0x26: [frame(OK)],                                                                  # MKDIR -> OK
    0x24: [frame(OK)],                                                                  # DELETE -> OK
}

problems = []

def read_exactly(conn, count):
    data = b""
    while len(data) < count:
        more = conn.recv(count - len(data))
        if not more: return None
        data += more
    return data

def serve(listener):
    conn, _ = listener.accept()
    requests = 0
    while True:
        header = read_exactly(conn, 5)
        if header is None: break
        kind, length = header[0], struct.unpack(">I", header[1:])[0]
        if read_exactly(conn, length) is None:
            problems.append("the client closed in the middle of a frame")
            break
        if kind == DATA: continue
        requests += 1
        response = b"".join(ANSWERS.get(kind, [frame(ERROR, bytes.fromhex("000301"))]))
        # In three pieces, a pause before each: a client that takes "some bytes arrived" or
        # "nothing for a moment" as the end of the response sends its next request too early.
        third = max(1, len(response) // 3)
        for piece in (response[:third], response[third:2 * third], response[2 * third:]):
            time.sleep(0.4)
            if select.select([conn], [], [], 0)[0] and conn.recv(1, socket.MSG_PEEK):
                problems.append("frame type 0x%02x: the next request arrived before this response was complete" % kind)
                conn.close()
                return
            conn.sendall(piece)
    if requests != 15:
        problems.append("%d requests were made where the session has 15" % requests)
    conn.close()

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
thread = threading.Thread(target=serve, args=(listener,), daemon=True)
thread.start()
run = subprocess.run([sys.executable, SCRIPT, str(listener.getsockname()[1])], capture_output=True, text=True, timeout=120)
thread.join(10)
if run.returncode != 0 and not problems:
    problems.append("session.py exited with %d: %s" % (run.returncode, run.stderr.strip()[-300:]))
if problems:
    print("FAIL: " + "; ".join(problems))
    sys.exit(1)
print("session.py read each response in full before its next request")
