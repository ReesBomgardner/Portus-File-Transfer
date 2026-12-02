# Second decoder

`decoder.py` decodes Portus frames. It was written from `docs/protocol.md` alone, by an
implementer that was given that one file and nothing else: no Java, no tests, no other part of
this repository. Its only purpose is to disagree with the Java parser. Where the two give
different verdicts on the same bytes, one has a bug or the specification is ambiguous.

- `decoder.py`: the decoder. Do not fix it by reading the Java; fix the document, then have the
  decoder corrected from the document.
- `test_spec.py`: its author's own tests against section 11.
- `generate.py`: makes inputs for both decoders: the frames of section 11, hand-made frames
  with boundary values, and mutations of both.

Run the comparison with `make check-decoders` (`COUNT=1000000 SEED=7` for a different run).

## Line format

Input, one per line: `C <hex>` or `S <hex>` is a buffer meant to hold one frame sent by the
client or the server; `N <hex>` is the bytes of a file name, without its length prefix, as a
server announcing 255-byte names would treat it.

Output, one line per input line:

| Line | Meaning |
|---|---|
| `OK <TYPE> key=value …` | A well-formed frame. Names are printed as the hex of their bytes as received |
| `ERR <NAME>` | The error from section 8 that the receiver reports |
| `CLOSE` | The receiver closes without answering (section 6.1, rule 2) |
| `INCOMPLETE` / `EXTRA` | The buffer holds less or more than one frame |
| `NAME <hex>` | For `N`: the name as stored, after normalization |
| `BADLINE` | The input line itself is not in this format |

Both decoders are stateless: they know who sent a frame but not what state the connection is
in. So a client's first frame is treated as any other frame unless its type is `HELLO`, and
`DATA` and `END` are judged without knowing how many bytes an upload still expects. Those
state-dependent rules are tested against the real server in `ProtocolTest` instead.

Two things the specification leaves to the server's machine, and what this decoder assumes:

- **NFC (5.1, rule 9)** is whatever Unicode version the runtime ships (Python's `unicodedata`).
  Two decoders on different versions can disagree on a code point assigned in between.
- **Rule 8 of 5.1** depends on the server's filesystem. This decoder takes a POSIX server,
  which refuses none of `NUL`, `a:b` or `a.`, and `max_name_bytes` = 255.

## How independent it is

The folder layouts (`MKDIR`, path fields up to 4,096 bytes, `LIST`'s `folder`, `LIST_PAGE`'s
`kind`, `DELETE`'s `flags`) were added by an author who had also read the Java parser, so for
those fields this decoder was not written from the document alone. `make check-decoders`
agreeing on them shows the two are consistent, not that both read the document right.
