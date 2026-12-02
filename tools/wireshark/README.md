# Wireshark dissector

`portus.lua` decodes Portus frames in an unencrypted capture. It was written from the tables in
`docs/protocol.md`, not from the Java, so a capture that decodes with no expert errors is
evidence, from a tool that shares no code with this project, that the wire matches the document.

Portus itself only speaks inside TLS, so the capture is made against the reference server
(`tools/reference-server`), which has an unencrypted `--plain` mode for exactly this. That checks
the dissector against the document through a second program; that the Java implementation sends
the same bytes is checked by `make check-decoders` and the section 11 tests.

`session.py` sends one request at a time and reads each whole response before the next
(6.2.1); `make check-session` checks that against a strict stand-in server.

## Making and checking a capture (macOS)

```
mkdir -p /tmp/cap/files
python3 tools/reference-server/server.py --port 3002 --plain --user u --share files=/tmp/cap/files   # terminal 1
sudo tcpdump -i lo0 -B 16384 -w portus.pcap 'tcp port 3002'                                        # terminal 2
python3 tools/wireshark/session.py 3002                                                           # terminal 3
```

`session.py` performs the handshake, a listing, an upload and a download, then makes a folder,
lists it, moves a file into it, is refused a non-recursive delete and a move into itself, and
deletes it recursively, using the bytes of section 11. Capture with `-B 16384`: with tcpdump's
default buffer, packets of the 3 MiB upload can be dropped, and the dissector then reads the
upload's middle as frame headers ("frame too large"). Then:

```
tshark -X lua_script:tools/wireshark/portus.lua -d tcp.port==3002,portus -r portus.pcap
tshark -X lua_script:tools/wireshark/portus.lua -d tcp.port==3002,portus -r portus.pcap -Y "_ws.expert.severity == error"
```

The first shows one line per frame (`HELLO versions 1-1`, `HELLO_OK version 1`, `LIST files/`,
…). The second prints nothing. If it prints a frame, either the implementation or the dissector
disagrees with the document; the document decides which.

`session.py` ends with a 3 MiB upload, so the capture holds 64 KiB `DATA` frames that span many
TCP segments. The dissector hands framing to Wireshark's own reassembly (`dissect_tcp_pdus`),
which needs the TCP preference "Allow subdissector to reassemble TCP streams" left on, its
default. If large frames show "payload ends inside", check that preference first.

One cosmetic defect: when one packet holds several frames, the Info column runs them together.
The frames themselves decode correctly.
