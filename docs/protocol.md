# The Portus protocol, version 1

Runs inside TLS 1.3. [conformance.md](conformance.md) maps each rule to the test that checks it.
Related: [threat-model.md](threat-model.md), and ADRs [0001](adr/0001-transport-tls-1.3.md)
(transport), [0002](adr/0002-identity-keys-only.md) (identity) and
[0003](adr/0003-authorization-per-user-shares.md) (authorization).

## 1. Scope

How a client moves files to and from the shares a server offers: a version handshake, typed
length-prefixed frames, long-lived connections, 64-bit sizes, a SHA-256 over every file, resume
from an offset, paged listings, and folders.

Not covered: messages the server sends unasked, compression, more than one request in flight
on a connection, and cryptography. Confidentiality, integrity in transit and identity come
from TLS (section 3).

## 2. Conventions

MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119 and RFC 8174, and only in
capitals.

- Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64` are 1, 2, 4 and 8 bytes.
  `i64` is a signed 8-byte two's-complement integer.
- Every `u64` MUST be at most 2^63 − 1; a larger value makes the frame malformed. An `i64` may
  hold any value.
- `bytes[n]` is exactly n bytes.
- The *client* is the side that opened the connection. The *principal* is the identity the
  server attached to the connection (section 3).
- Hex dumps show bytes in the order sent.

## 3. Transport

1. Each connection is one reliable, ordered byte stream.
2. A server MUST accept the protocol only inside TLS 1.3 (ADR-0001), with the client
   authenticated by its certificate (ADR-0002). The principal is the user mapped to that
   certificate's key. Only the key counts: a server MUST NOT accept or refuse a client for its
   certificate's names, dates or signature. The TLS handshake, client authentication
   included, MUST be complete before the server reads a protocol byte.
3. TLS session resumption and 0-RTT data MUST NOT be used.
4. A client MUST offer the ALPN identifier `portus` and no other, and MUST abort the handshake
   if anything else, or nothing, is selected. A server MUST select `portus` only, and MUST
   refuse a connection on which it was not selected before reading a protocol byte. A server
   need not detect other identifiers offered alongside `portus`. (This stops a peer that
   believes it speaks another protocol over TLS from driving a Portus endpoint.)
5. A clean end of connection is a TLS `close_notify` received between frames, outside a
   transfer. Any other end of stream is a failure, and the operation in progress MUST NOT be
   treated as complete.
6. In TLS 1.3 a client learns that its key was refused only when a read or write fails after
   its side of the handshake. A client whose connection fails after it verified the server's
   key and before `HELLO_OK`, without an `ERROR`, MUST report that the server did not accept
   its key, naming the key's fingerprint, and not a generic network error. (A connection lost
   then for another reason looks the same.) It MUST NOT retry on its own, since failed
   handshakes count towards a ban, except once when the person took longer to accept a new
   server key than the server allows for a handshake.
7. A conforming server has no unencrypted mode.
8. A key's *fingerprint* is `SHA256:` followed by the 43 characters of the unpadded base64
   (RFC 4648, section 4) of the SHA-256 of the key's DER-encoded SubjectPublicKeyInfo
   (RFC 5280). Lists of authorized keys and records of server keys hold exactly this form. An
   entry in any other form (hexadecimal, padded, without the prefix, a digest of a whole
   certificate or of an OpenSSH key) MUST be rejected and reported, not interpreted. For a key
   file:
   `openssl pkey -in KEY -pubout -outform DER | openssl dgst -sha256 -binary | openssl base64 | tr -d =`

## 4. Frames

After the transport is set up, everything is a sequence of frames:

```
+--------+----------------+===================+
| type   | length         | payload           |
| u8     | u32            | bytes[length]     |
+--------+----------------+===================+
```

1. `length` is the payload size in bytes and MUST be at most 65,536 (`MAX_PAYLOAD`). The limit
   is fixed, not negotiated.
2. A receiver MUST check `length` before allocating or reading the payload. A larger value is
   the fatal error `FRAME_TOO_LARGE`.
3. Each frame type has one payload layout (section 7). A payload shorter or longer than its
   layout, or whose fields break a rule of section 5, is malformed. `HELLO` is the one
   exception (section 6.1).
4. A frame type that this version does not define, or that the receiver's state does not allow
   (section 6.3), is the fatal error `UNEXPECTED_FRAME`.
5. A receiver MUST report the first check that fails, in this order: `length` (rule 2), then
   type and state (rule 4), both from the header before the payload is read, then the payload
   (rule 3). A server that has not yet received `HELLO` follows section 6.1, rule 2 instead,
   and reports nothing. Whether a `DATA` or `END` fits the bytes still expected (6.3) is known
   from the header and is reported without reading the payload. A receiver MAY likewise report
   from the header a `length` that no payload of the type can have.
6. Rules 2 to 5 bind a client reading the server's frames too. For a client, "not allowed"
   means a type only clients send, or one that is not a possible response to its request. A
   client cannot send `ERROR`: it closes the connection (6.3), and the error names are for its
   own log.
7. A frame is malformed only where this document says so: a payload that does not fit its
   layout; a broken rule of section 2 or section 5; a `HELLO` with reversed versions (6.1);
   and, while an upload is open, a `DATA` larger than the bytes still expected or an `END`
   while bytes are still expected (6.3). `DATA` or `END` with no upload open is
   `UNEXPECTED_FRAME` (rule 4). A value that breaks some other duty of the sender (a `SHARES`
   list out of order, a `HELLO_OK` name limit outside 255 to 1,024, an `ERROR` whose `fatal`
   contradicts section 8) is not malformed; a client that notices one SHOULD close the
   connection.
8. Frame types, all 0x10 or above:

| Type | Name | Sent by | Payload |
|---|---|---|---|
| 0x10 | `HELLO` | client | `magic bytes[4]`, `min_version u16`, `max_version u16` |
| 0x11 | `HELLO_OK` | server | `version u16`, `max_name_bytes u16`, `idle_timeout_s u16`, `max_file_size u64` |
| 0x12 | `ERROR` | server | `code u16`, `fatal u8` |
| 0x13 | `PING` | client | empty |
| 0x14 | `PONG` | server | empty |
| 0x15 | `OK` | server | empty |
| 0x20 | `LIST_SHARES` | client | empty |
| 0x21 | `SHARES` | server | `count u16`, then `count` × (`share name`, `access u8`, `capacity u64`, `used u64`) |
| 0x22 | `LIST` | client | `share name`, `folder path`, `after name`, `limit u16` |
| 0x23 | `LIST_PAGE` | server | `more u8`, `count u16`, then `count` × (`name`, `kind u8`, `size u64`, `mtime i64`) |
| 0x24 | `DELETE` | client | `share name`, `path`, `flags u8` |
| 0x25 | `RENAME` | client | `share name`, `from path`, `to path`, `flags u8` |
| 0x26 | `MKDIR` | client | `share name`, `path` |
| 0x30 | `DOWNLOAD` | client | `share name`, `path`, `offset u64` |
| 0x31 | `DOWNLOAD_OK` | server | `size u64`, `mtime i64` |
| 0x32 | `UPLOAD` | client | `share name`, `path`, `size u64`, `flags u8` |
| 0x33 | `UPLOAD_OK` | server | `offset u64` |
| 0x34 | `DATA` | either | 1 to 65,536 bytes of file content; `length` 0 is malformed |
| 0x35 | `END` | either | `sha256 bytes[32]` |

## 5. Field types

### 5.1 Names

A `name` is `length u16` followed by `length` bytes of UTF-8. Share names, the `after` field of
`LIST` and the names in a `LIST_PAGE` are names, and each segment of a path (5.2) follows the
same validity rules.

Syntax, checked when any frame from either side is parsed. A violation is a malformed frame:

1. The bytes MUST be well-formed UTF-8: no overlong forms, no surrogates, nothing above
   U+10FFFF. A receiver MUST NOT repair or replace bad sequences.
2. `length` MUST be at most 1,024.
3. `length` MUST NOT be zero, except in the `after` field of `LIST`.

Validity, checked by the server after it normalizes the name to NFC. A violation is the
request error `INVALID_NAME`. A valid name:

4. is at most `max_name_bytes` bytes in its NFC UTF-8 form, as announced in `HELLO_OK` (a server
   MUST announce at least 255 and at most 1,024; normalizing can change a name's length);
5. contains none of: U+0000–U+001F and U+007F–U+009F (control characters), U+2028 and U+2029
   (line and paragraph separators), U+202A–U+202E and U+2066–U+2069 (bidirectional embedding,
   override and isolate), U+200B, U+2060 and U+FEFF (invisible). Other format characters are
   allowed, including U+200C, U+200D, U+200E, U+200F and U+061C, which some scripts and emoji
   need;
6. contains neither `/` nor `\`;
7. does not begin with `.` (reserved for the server's staging files);
8. is one the server's filesystem accepts as a single ordinary name. (On Windows that excludes
   `:`, device names such as `NUL`, and a trailing dot or space.)

Normalization:

9. A server MUST normalize every name it receives to NFC before validating, comparing or
   storing it. Every name a server sends MUST be in NFC and valid.
10. A client SHOULD send names in NFC and MUST compare names in NFC.
11. A file or folder whose name on disk is invalid or not in NFC does not exist for this
    protocol: it is not listed, cannot be named, and nothing inside such a folder can be
    reached. The server MUST NOT hide it silently: at start and whenever it lists a share, it
    MUST log each such name not yet reported, with the rule it breaks. Names beginning with
    `.` are reserved, not mistakes, and are not logged. Where the filesystem takes two
    spellings (case, normalization form) for one name, a request MUST NOT reach such a file
    through the valid spelling: reading, deleting or renaming it is `NOT_FOUND`, and writing
    onto it is `NAME_UNAVAILABLE`.
12. A share name is at most 64 bytes in NFC. That limits what a server may configure; it is
    not a syntax rule. A share name in a request is normalized and looked up, rules 4–8 are
    not applied, and one that matches no share is answered like any unknown share (section 7).
13. The `after` field of `LIST` is normalized but not validated: it is only compared.

The server's filesystem decides whether two names (differing in case, say) are the same file;
a client MUST NOT assume they are distinct. A client cannot assume the server enforced rule 5,
and MUST neutralize control and bidirectional-control characters before writing a received
name to a terminal or log.

### 5.2 Paths

A `path` names a file or folder inside a share. It is encoded like a `name`, and is one or more
*segments* joined by `/`, with no leading `/`: `Shows/Firefly (2002)/Season 01`.

Syntax. A violation is a malformed frame:

1. The bytes MUST be well-formed UTF-8, as in 5.1, rule 1.
2. `length` MUST be at most 4,096.
3. `length` MUST NOT be zero, except in the `folder` field of `LIST`, where empty means the
   share's own folder.

Validity, after NFC. A violation is `INVALID_NAME`. A valid path:

4. has no empty segment: no leading or trailing `/`, and no `//`;
5. has every segment valid by 5.1, rules 4 to 8 (so no `.`, `..` or `\`);
6. has at most 32 segments and at most 4,096 bytes in NFC;
7. is one the server's filesystem can hold.

Normalization:

8. A server MUST normalize every path it receives to NFC before validating, comparing or using
   it, and every name in a `LIST_PAGE` MUST be in NFC and valid. A client SHOULD send NFC.
9. Paths are compared segment by segment. A path is *inside* another when the other's segments
   are its first segments: `Shows/Firefly` is inside `Shows`, and `Showsx` is not.

Resolution:

10. A server MUST resolve a path one segment at a time from the share's folder, and every
    segment but the last MUST be a folder. It MUST NOT follow a symbolic link, or any entry
    that is neither a regular file nor a folder, at any level. Before the last segment, such
    an entry, or a folder under a name 5.1 rule 11 hides, makes the path `NOT_FOUND`. As the
    last segment it is `NOT_FOUND` to read, list, delete or rename, and `NAME_UNAVAILABLE`
    where something would be created there. On Windows, a folder that is also a reparse point
    (a junction) counts as a symbolic link.
11. This protocol never creates a symbolic link, and rule 10 puts one made by other means out
    of reach.
12. A regular file with more than one name (a hard link) may be the same file as one outside
    the share. A server MAY treat it as an entry of rule 10, and SHOULD unless the share's
    operator allows hard links. A server MUST NOT write into a partial upload (7.6) that has
    another name.

### 5.3 Other fields

- `size`, `offset`, `capacity`, `used`: byte counts.
- `mtime`: last modification time, signed milliseconds since 1970-01-01T00:00:00Z.
- `sha256`: the SHA-256 (FIPS 180-4) of the whole file, bytes 0 to `size` − 1, whatever offset
  the transfer started at.
- `flags`: bit 0 (0x01) `OVERWRITE`, for `RENAME` and `UPLOAD`; bit 1 (0x02) `RESUME`, for
  `UPLOAD`; bit 2 (0x04) `RECURSIVE`, for `DELETE`. A bit not defined for the frame MUST be
  zero, or the frame is malformed: `RENAME` accepts 0 and 1, `UPLOAD` 0 to 3, `DELETE` 0 and 4.
- `kind`: 1 = file, 2 = folder. `access`: 1 = read-only, 2 = read-write. `more` and `fatal`:
  0 or 1. Any other value is malformed.

## 6. Connection

### 6.1 Handshake

1. The client MUST send `HELLO` first, with `magic` `50 52 54 53` ("PRTS"). `min_version` and
   `max_version` bound the versions it speaks; `min_version` > `max_version` is malformed.
2. If the first bytes a server receives are not a `HELLO` header with a `length` from 8 to
   `MAX_PAYLOAD` followed by the right `magic`, the server MUST close without sending
   anything. This rule comes before every rule of section 4. The server MUST check `magic` as
   soon as its four bytes arrive. Once the magic is right, section 4 applies to the rest of
   the `HELLO`, and if it does not arrive in time the server MAY send `TIMEOUT` before closing
   (section 9). Before then it MUST NOT.
3. The layout of `HELLO` up to `max_version` is the same in every version. A receiver MUST
   ignore any bytes after `max_version`; no other frame may carry extra bytes.
4. The server selects the highest version it supports within the client's range and answers
   `HELLO_OK`. If there is none, it answers `ERROR` `UNSUPPORTED_VERSION` and closes; at a
   connection limit, `ERROR` `TOO_MANY_CONNECTIONS` and closes. Where more than one applies,
   the order is: a malformed `HELLO`, `UNSUPPORTED_VERSION`, `TOO_MANY_CONNECTIONS`. Any range
   that contains 1 is accepted, including one starting at 0.
5. This document defines version 1 only.
6. The values in `HELLO_OK` hold for the connection: `max_name_bytes` (5.1), `max_file_size`
   (the largest `UPLOAD` `size` the server accepts) and `idle_timeout_s` (section 9).
7. A client MUST close the connection if `HELLO_OK` names a version outside its range.

### 6.2 Requests

1. After `HELLO_OK` the client sends requests one at a time, and MUST NOT send one before it
   has the complete response to the previous one. The first request MAY go with `HELLO`.
2. A server sends frames only in response to a request, except that it MAY send a fatal
   `ERROR` at any time before closing (section 8).
3. There is no cancel. A client abandons a transfer by closing the connection, and resumes it
   later (7.5, 7.6).
4. A connection carries any number of requests. For parallel work a client opens more
   connections, within the server's limits. An interactive client SHOULD keep a small pool,
   since one connection can't list while it transfers.

### 6.3 Server states

| State | Frame received | Action | Next state |
|---|---|---|---|
| `AWAIT_HELLO` | `HELLO` with the right magic | `HELLO_OK` | `READY` |
| `AWAIT_HELLO` | `HELLO` with the right magic | fatal `MALFORMED_FRAME`, `UNSUPPORTED_VERSION` or `TOO_MANY_CONNECTIONS`; if it never completes, fatal `TIMEOUT` or a silent close | closed |
| `AWAIT_HELLO` | anything else | close silently | closed |
| `READY` | `PING` | `PONG` | `READY` |
| `READY` | `LIST_SHARES`, `LIST`, `DELETE`, `RENAME`, `MKDIR` | the response in section 7 | `READY` |
| `READY` | `DOWNLOAD` | `ERROR`; or `DOWNLOAD_OK`, `DATA`…, `END` | `READY` |
| `READY` | `UPLOAD` | `ERROR` | `READY` |
| `READY` | `UPLOAD` | `UPLOAD_OK` | `RECEIVING` |
| `RECEIVING` | `DATA` no larger than the bytes still expected | store | `RECEIVING` |
| `RECEIVING` | `END` when no bytes are still expected | `OK` or `ERROR` | `READY` |
| `RECEIVING` | `DATA` larger than the bytes still expected, or `END` while bytes are still expected | fatal `MALFORMED_FRAME` | closed |
| `READY`, `RECEIVING` | any other frame, including `DATA` or `END` in `READY` and a server-only type | fatal `UNEXPECTED_FRAME` | closed |

A client in the middle of a download accepts `DATA` up to the bytes still expected, then
`END`, or a fatal `ERROR`. Anything else is a protocol failure: the client MUST close the
connection, and MAY keep the bytes already received for a later resume.

## 7. Operations

Every operation names a share. A server MUST evaluate each request against the connection's
principal at the time of the request (ADR-0003), making these checks first, in this order, and
reporting the first that fails, so that two servers answer the same request identically:

1. A share that does not exist, or that the principal has no access to: `ACCESS_DENIED`. The
   two cases MUST be indistinguishable.
2. `DELETE`, `RENAME`, `MKDIR` or `UPLOAD` on a share the principal may only read: `READ_ONLY`.
3. A path that breaks 5.2, rules 4–7: `INVALID_NAME`.

Then the checks listed under each operation. Any request may also be answered `STORAGE_ERROR`
if the server's filesystem fails.

*Revocation.* When a principal's key is removed from the authorized keys, the server MUST close
every open connection of that principal within 1 second, whatever it is doing. It sends
`ACCESS_REVOKED` where it can; a connection that has not yet sent the header and magic of a
`HELLO` is closed without it (6.1, rule 2).

*What a share holds.* Regular files and folders, at any depth. Anything else is not listed and
never followed (5.2, rule 10). The share's own folder is not a path: it can't be deleted,
renamed or made.

*The folder a path is in.* `MKDIR`, `UPLOAD`, and `RENAME` at its `to`, need the folder that
holds the last segment to exist; if it doesn't, the answer is `NOT_FOUND`. Nothing makes
missing folders above a path; a client makes them one `MKDIR` at a time.

*Uploads in progress.* An upload does not exist under its name until it is stored (7.6, rule 7).
Until then `LIST`, `DOWNLOAD`, `DELETE` and `RENAME` see only what is already stored under that
name, and neither affects the other. A file deleted, or a name taken, during an upload is
settled when the upload finishes (7.6, rules 2 and 8). If the upload's folder is deleted or
moved away meanwhile, its `END` is answered `NOT_FOUND` and the upload discarded. Only a second
`UPLOAD` to the same path is refused (`BUSY`).

### 7.1 PING

`PING` → `PONG`. It only restarts the idle timer.

### 7.2 LIST_SHARES

`LIST_SHARES` → `SHARES`: every share the principal can access, ordered by name (byte order).
A principal MUST NOT have access to more than 256 shares.

`capacity` is the share's size limit in bytes, 0 meaning none. `used` is what counts against
it: every regular file in the share at any depth, shown by this protocol or not (5.1, rule 11),
plus the reservations of uploads in progress and of kept partial uploads (7.6, rule 2). Links
are not followed, so nothing outside the share counts, and `used` can exceed what a listing
adds up to. Both numbers belong to the share, whoever asks, and `used` is reported with or
without a capacity. `used` is above `capacity` only while an upload whose file was renamed away
waits to be refused (7.6, rule 2).

### 7.3 LIST

`LIST` → `LIST_PAGE`, or `NOT_FOUND` if `folder` does not exist or is not a folder. It lists
the files and folders directly in one folder (the share's own when `folder` is empty). A
folder's `size` is 0 and its `mtime` is its own.

1. Entries are ordered by the bytes of their NFC UTF-8 names (equivalently, by code point). A
   client may display them in any order.
2. A page holds the first entries whose names are greater than `after`; an empty `after` means
   from the start. `after` need not name an existing entry.
3. The server returns at most `limit` entries (0: no limit from the client), and never more
   than fit in one frame. If any entry qualifies, the page MUST hold at least one.
4. `more` is 1 if entries greater than the page's last remain, else 0.
5. To read a whole folder, a client repeats `LIST` with `after` set to the last name received
   until `more` is 0. Every entry that kept one name throughout is returned exactly once;
   entries created, renamed or deleted meanwhile may or may not appear. The server keeps no
   state between pages.
6. Uploads in progress are not listed.

### 7.4 DELETE, RENAME and MKDIR

`DELETE` → `OK`, or `ERROR`:

1. `NOT_FOUND` if `path` does not exist.
2. `FOLDER_NOT_EMPTY` if `path` is a folder with anything in it and `RECURSIVE` is not set. An
   empty folder, or a file, is deleted either way.
3. With `RECURSIVE`, a folder goes with everything in it, at any depth, including entries this
   protocol does not show. A symbolic link is removed, never followed. This is not atomic: if
   the filesystem fails partway, the answer is `STORAGE_ERROR` and what was deleted stays
   deleted. A file being downloaded is deleted all the same; the download goes on from the
   file it opened (7.5, rule 3).

`RENAME` → `OK`, or `ERROR`. It renames a file or folder, and moves it when `to` is in another
folder. Checks, in this order:

1. `NOT_FOUND` if `from` does not exist, or the folder that would hold `to` does not.
2. `INVALID_MOVE` if `from` is a folder and the folder that would hold `to` is `from` or inside
   it, as the server's filesystem sees it.
3. `NAME_UNAVAILABLE` if `to` is a folder, or something this protocol does not show, and is not
   the same entry as `from`.
4. `ALREADY_EXISTS` if `to` is a file that is not the same entry as `from`, and `OVERWRITE` is
   not set or `from` is a folder. `OVERWRITE` replaces a file with a file; nothing replaces a
   folder, and a folder replaces nothing.
5. Renaming an entry to itself succeeds and changes nothing; to another spelling the
   filesystem takes for the same name (another case), it succeeds and changes the spelling.
6. A rename, including the move of a folder with everything in it, MUST be atomic: the entry is
   always either at `from` or at `to`, and with `OVERWRITE` the file at `to` is always either
   the old one or the new one.
7. Without `OVERWRITE`, the server MUST NOT replace a file, including one created between its
   check and the rename.
8. A rename never crosses shares.

`MKDIR` → `OK`, or `ERROR`, in this order:

1. `NOT_FOUND` if the folder that would hold `path` does not exist.
2. `ALREADY_EXISTS` if a file or folder this protocol shows is at `path`.
3. `NAME_UNAVAILABLE` if something this protocol does not show is at `path`.
4. Making the folder MUST be atomic: of two `MKDIR` of one path, one succeeds and the other is
   answered `ALREADY_EXISTS`. A new folder is empty.

### 7.5 DOWNLOAD

```
client: DOWNLOAD(share, name, offset)
server: DOWNLOAD_OK(size, mtime)  DATA…  END(sha256)        or  ERROR
```

1. Errors before any data, in this order: `NOT_FOUND`, also for a folder (a client downloads a
   folder by listing it); `INVALID_OFFSET` if `offset` > `size`.
2. After `DOWNLOAD_OK` the server sends exactly `size` − `offset` bytes, from `offset`, in
   `DATA` frames, then `END`. With `offset` = `size` there is no `DATA`.
3. Every byte sent, and the digest, MUST come from one version of the file. The server MUST
   open the file once, take `size` from the open file and read everything through it, and MUST
   replace or remove stored files only by renaming or unlinking, never by writing into them;
   an open file is then never changed by this protocol. Another program on the server writing
   into the file in place is not covered: a server SHOULD detect that (the open file's size or
   modification time changed) and then not send `END`. If the server can't send what it
   announced, or detects such a write, it sends `STORAGE_ERROR` with `fatal` = 1 and closes.
4. `sha256` covers the whole file, so with `offset` > 0 the server also digests the bytes it
   does not send.
5. The client MUST compute SHA-256 over the complete file as it will be stored (bytes it
   already held, then those received) and compare it with `sha256` before the file takes its
   final name. On a mismatch it MUST discard all of it, keeping nothing for resume. A client
   MUST treat `DATA` beyond the announced bytes as a protocol failure and stop.
6. To resume, a client sends as `offset` the bytes it holds. It MUST have recorded `size` and
   `mtime` from the earlier attempt and, if `DOWNLOAD_OK` differs in either, MUST start again
   from 0. (This saves a wasted transfer; rule 5 is what guarantees correctness.)
7. Until rule 5 passes, the client MUST keep the content under a name that can't be mistaken
   for a complete file.

### 7.6 UPLOAD

```
client: UPLOAD(share, name, size, flags)
server: UPLOAD_OK(offset)                                    or  ERROR
client: DATA…  END(sha256)
server: OK                                                   or  ERROR
```

1. Errors before any data, in this order: `FILE_TOO_LARGE` if `size` > `max_file_size`;
   `NOT_FOUND` if the folder that would hold `path` does not exist; `NAME_UNAVAILABLE` if
   `path` is a folder or something this protocol does not show; `ALREADY_EXISTS` if a file is
   at `path` and `OVERWRITE` is not set; `BUSY` if another upload to the same share and path is
   in progress on any connection; `QUOTA_EXCEEDED` if the share has no room for the
   reservation (rule 2), or if the server checks the storage holding the share (it MAY) and
   finds no room for what the upload has left to write. For `BUSY`, and for finding a partial
   upload to resume (rule 4), two paths are the same when their NFC bytes are the same,
   whatever the filesystem makes of case.
2. Approving an upload reserves room against the share's capacity: `size` bytes, or with
   `OVERWRITE` and a file stored at `path`, `size` less that file's size, never below 0. The
   check and the reservation MUST be atomic with respect to other uploads. The reservation
   ends when the file is stored or the partial upload discarded; a discarded upload leaves the
   file it would have replaced as it was. If that file is deleted or renamed away during the
   upload, the reservation becomes `size`, and if the share has no room for it when the upload
   is complete, `END` is answered `QUOTA_EXCEEDED` and the upload discarded. A server MUST NOT
   store an upload that takes a share's stored files over its capacity.
3. The client MUST NOT send `DATA` before `UPLOAD_OK`.
4. `offset` is how many bytes of this upload the server already holds. Without `RESUME` the
   server MUST discard anything it holds and answer 0. With `RESUME` it MAY answer the length
   of a partial upload kept from an earlier connection by the same principal, to the same
   share and path, with the same `size`; if it holds all `size` bytes, `offset` is `size` and
   the client sends `END` alone. An approved upload discards the principal's partial uploads to
   that path with another `size`. An `UPLOAD` answered with `ERROR` discards nothing. A
   principal's own partial upload is not counted against it twice under rule 2. Partial
   uploads of different principals are independent, and a kept one that is not in progress
   does not cause `BUSY`.
5. The client sends exactly `size` − `offset` bytes, from `offset`, then `END` with the digest
   of the whole file. `DATA` beyond `size`, or `END` before `size` bytes are held, is
   malformed.
6. The server MUST compute SHA-256 over the complete content (bytes it already held, then those
   received) and compare it with `sha256`. On a mismatch it MUST discard all of it, release the
   reservation and answer `HASH_MISMATCH`.
7. Only after rule 6 passes does the file appear at `path`, atomically: no reader or listing
   ever sees part of it. The server SHOULD flush the content, then the folder that holds the
   new name, to stable storage before it answers `OK`. `OK` means the file is stored.
8. Without `OVERWRITE`, the server MUST NOT replace a file, including one created during the
   upload: it answers `ALREADY_EXISTS` and discards the upload. A name taken during the upload
   by something that is not a file is `NAME_UNAVAILABLE`, with or without `OVERWRITE`. If the
   folder that would hold the file is gone when the upload is complete, the answer is
   `NOT_FOUND`.
9. If the connection ends or times out before `END`, the server SHOULD keep the bytes received
   as a partial upload for a limited time, with its reservation, so that the client can resume.
   If the upload ends in a protocol error instead, the server MUST discard them.
10. A client resuming MUST send `END` over the file as it is now. If the file changed since the
    first attempt, rule 6 fails and the upload starts again from 0.

## 8. Errors

`ERROR` carries a code and whether the connection survives, and no text: text chosen by the
peer could forge a log line or steer a terminal.

1. After sending `ERROR` with `fatal` = 1 the server MUST close the connection. After receiving
   one, the client MUST consider the connection closed.
2. A code marked fatal below MUST be sent with `fatal` = 1. A request error is sent with
   `fatal` = 0 when it answers a request before any `DATA`, or answers the client's `END`. It is
   sent with `fatal` = 1 when it interrupts a transfer, that is, when the server stops reading
   or sending `DATA` before `END`.
3. A client MUST handle an unknown code as a failure of the current request and MUST obey
   `fatal`.
4. A server that closes on a fatal error may be unable to deliver the `ERROR`. A client MUST
   treat an unexpected end of stream as a fatal error.
5. A server MUST log every `ERROR` it sends, and every connection it closes without one, with
   the specific reason (which field, rule or limit). Text from the peer MUST be escaped there.
6. *Retry* says what a client can usefully do next. A client SHOULD NOT send a request again
   unchanged after "No" or a Retry that names a change; after "Later" it MAY, waiting longer
   each time. A transfer interrupted by an error is retried on a new connection and resumes.

| Code | Name | Fatal | Meaning | Retry |
|---|---|---|---|---|
| 0x0001 | `MALFORMED_FRAME` | yes | A payload broke its layout or a syntax rule | No: the client is wrong |
| 0x0002 | `FRAME_TOO_LARGE` | yes | `length` > `MAX_PAYLOAD` | No: the client is wrong |
| 0x0003 | `UNEXPECTED_FRAME` | yes | Unknown frame type, or one not allowed in this state | No: the client is wrong |
| 0x0004 | `UNSUPPORTED_VERSION` | yes | No common version | No: one side needs updating |
| 0x0005 | `TOO_MANY_CONNECTIONS` | yes | The principal or the server is at its connection limit | Later, waiting longer each time |
| 0x0006 | `TIMEOUT` | yes | A limit in section 9 expired | Yes, on a new connection; a transfer resumes |
| 0x0007 | `INTERNAL_ERROR` | yes | The server failed in a way this table does not cover | Later, once |
| 0x0008 | `ACCESS_REVOKED` | yes | The principal's key was removed while connected | No |
| 0x0100 | `ACCESS_DENIED` | no | No such share, or no access to it | No |
| 0x0101 | `READ_ONLY` | no | The share is read-only for this principal | No |
| 0x0102 | `NOT_FOUND` | no | No such file or folder, or the folder that would hold it does not exist | No |
| 0x0103 | `INVALID_NAME` | no | A path failed section 5.2, rules 4–7 | With another name |
| 0x0104 | `ALREADY_EXISTS` | no | The target exists and `OVERWRITE` was not set | With `OVERWRITE`, or another name |
| 0x0105 | `NAME_UNAVAILABLE` | no | The target is a folder, or something this protocol does not show | With another name |
| 0x0106 | `BUSY` | no | Another upload to this name is in progress | Later |
| 0x0107 | `FILE_TOO_LARGE` | no | `size` > `max_file_size` | No |
| 0x0108 | `QUOTA_EXCEEDED` | no | The share, or the storage holding it, has no room for the upload | Once room is made |
| 0x0109 | `INVALID_OFFSET` | no | `offset` > `size` | From offset 0 |
| 0x010A | `HASH_MISMATCH` | no | The digest in `END` did not match the content | Yes, the whole file: nothing was kept |
| 0x010B | `STORAGE_ERROR` | no | The server's filesystem refused the operation | Later: a full disk, or on Windows a file open in another program |
| 0x010C | `FOLDER_NOT_EMPTY` | no | `DELETE` of a folder with something in it, without `RECURSIVE` | With `RECURSIVE` |
| 0x010D | `INVALID_MOVE` | no | `RENAME` of a folder into itself or a folder inside it | No |

## 9. Limits

A server MUST bound each of the following and close the connection when one is exceeded, with
`TIMEOUT` where it can (not before the magic of a `HELLO` has arrived; 6.1, rule 2). The values
are the server's; the defaults are the Java server's.

| Limit | Default |
|---|---|
| Time from connection (after TLS) to a complete `HELLO` | 10 s |
| Time between the first byte of a frame and its last | 10 s |
| Time in `READY` with no request (`idle_timeout_s`, announced) | 300 s |
| Time in a transfer with no progress | 30 s |
| Average rate of a transfer, below which it is cut off | 256 KiB/s, measured over no less than 120 s |
| Connections per principal | 8 |

A connection counts towards its principal's limit from its `HELLO` until it closes. The idle
time restarts at the end of every response. A transfer's average rate is taken from its start,
and is not judged before the measuring time has passed.

Left to the server, and a client MUST NOT rely on any of them: how long a partial upload is kept and
whether it outlives a restart; how many connections may wait without a `HELLO`; how long it
reads after a fatal `ERROR`; how much of a first frame that is not a `HELLO` it reads; how it
treats a request sent early (6.2), beyond serving requests in order; which share names it
allows; and how it keeps a file from being replaced (7.4 `RENAME`, rule 7; 7.6, rule 8).

A client MUST bound how long it waits for any response, and SHOULD allow longer for `UPLOAD_OK`
with `RESUME` and for `END`, when the server may be digesting bytes it already holds. To keep
an idle connection, a client sends `PING` more often than `idle_timeout_s`.

## 10. Security considerations

- **TLS.** Confidentiality, integrity in transit, both identities and protection against
  replayed bytes come from TLS 1.3 with mutual authentication (S1, S2, T1, I1, R1).
- **The digest.** `sha256` catches what TLS can't: a resumed transfer joined to a file that
  changed, and damage between the socket and the disk (T6). It proves nothing about who wrote
  a file. With the announced size and `END`, a download cut short can't pass as complete (T2),
  and a server can't send more than it announced (D5).
- **Parsing (T7).** Every length is checked before allocation, so one frame can make a peer
  allocate at most `MAX_PAYLOAD`. Strict layouts leave one valid reading of any input, which
  makes the parser practical to fuzz.
- **Names and paths (T4, T8, R3, I3).** Segment checks keep every request inside its share,
  and no link is followed, so a link put in a share by other means leads nowhere. Depth and
  length are bounded. Servers refuse control characters and clients neutralize them, since a
  client can't assume an honest server. NFC removes one way for two identical-looking names
  to differ; look-alike characters remain. Implementations on different Unicode versions can
  disagree about a character assigned in between.
- **Access (I2, E1, T3).** Nothing is reachable by default. `OVERWRITE` and `RECURSIVE` make
  replacing a file and deleting a tree deliberate. A share that doesn't exist and one that is
  forbidden answer alike, so share names can't be probed. A server SHOULD record in its audit
  log how many files and bytes a recursive delete removed.
- **Resource use (D1, D3).** One request at a time and a fixed frame limit bound memory per
  connection. `LIST` reads one folder; only `used` walks a whole share. Uploads started and
  abandoned can hold quota; the retention time and the connection limit bound that.
- **Downgrade.** Version selection is protected by TLS, and a server answers nothing to a peer
  whose first nine bytes are not a `HELLO` header and magic (6.1, rule 2).
- **Not addressed.** Sizes, timing and the number of files are visible to a network observer
  (I5, accepted). A server's administrator can read every file.

## 11. Examples

Generated by a script from the layouts above, before any implementation exists; an
implementation MUST reproduce them byte for byte.

Handshake. The client speaks version 1 only; the server announces 255-byte names, a 300 s idle
timeout and a 1 GiB file limit.

```
C  10 00 00 00 08  50 52 54 53  00 01  00 01
S  11 00 00 00 0e  00 01  00 ff  01 2c  00 00 00 00 40 00 00 00
```

Listing the folder of share `files` from the start. A folder, `Shows`, and two files:
`a.txt`, 6 bytes, and `résumé.pdf` (NFC), 5 GiB. Times are 2025-11-11T00:00:00Z, one minute
later and two minutes later. `Shows` comes first: `S` (0x53) is below `a` (0x61).

```
C  22 00 00 00 0d  00 05 66 69 6c 65 73  00 00  00 00  00 00
S  23 00 00 00 52  00  00 03
     00 05 53 68 6f 77 73                       02  00 00 00 00 00 00 00 00  00 00 01 9a 70 38 28 c0
     00 05 61 2e 74 78 74                       01  00 00 00 00 00 00 00 06  00 00 01 9a 70 36 54 00
     00 0c 72 c3 a9 73 75 6d c3 a9 2e 70 64 66  01  00 00 00 01 40 00 00 00  00 00 01 9a 70 37 3e 60
```

Listing the folder `Shows`:

```
C  22 00 00 00 12  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00 00  00 00
```

Making the folder `Shows/Firefly (2002)`:

```
C  26 00 00 00 1d  00 05 66 69 6c 65 73  00 14 53 68 6f 77 73 2f 46 69 72 65 66 6c 79 20 28 32 30 30 32 29
S  15 00 00 00 00
```

Moving `a.txt` into `Shows`, then deleting `Shows`: without `RECURSIVE` it is refused
(`FOLDER_NOT_EMPTY`, not fatal), with it the folder goes with everything in it.

```
C  25 00 00 00 1c  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 0b 53 68 6f 77 73 2f 61 2e 74 78 74  00
S  15 00 00 00 00
C  24 00 00 00 0f  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00
S  12 00 00 00 03  01 0c  00
C  24 00 00 00 0f  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  04
S  15 00 00 00 00
```

Moving a folder into a folder inside it, refused (`INVALID_MOVE`, not fatal):

```
C  25 00 00 00 1a  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00 09 53 68 6f 77 73 2f 4f 6c 64  00
S  12 00 00 00 03  01 0d  00
```

Uploading `a.txt`, whose content is the six bytes `hello\n`, with `RESUME` and nothing to
resume:

```
C  32 00 00 00 17  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 00 00 00 00 00 00 06  02
S  33 00 00 00 08  00 00 00 00 00 00 00 00
C  34 00 00 00 06  68 65 6c 6c 6f 0a
C  35 00 00 00 20  58 91 b5 b5 22 d5 df 08 6d 0f f0 b1 10 fb d9 d2
                   1b b4 fc 71 63 af 34 d0 82 86 a2 e8 46 f6 be 03
S  15 00 00 00 00
```

Resuming a download of the same file from byte 4. The digest is of all six bytes.

```
C  30 00 00 00 16  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 00 00 00 00 00 00 04
S  31 00 00 00 10  00 00 00 00 00 00 00 06  00 00 01 9a 70 36 54 00
S  34 00 00 00 02  6f 0a
S  35 00 00 00 20  58 91 b5 b5 22 d5 df 08 6d 0f f0 b1 10 fb d9 d2
                   1b b4 fc 71 63 af 34 d0 82 86 a2 e8 46 f6 be 03
```

Renaming with `OVERWRITE`, answered `NOT_FOUND` (the connection stays open):

```
C  25 00 00 00 16  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 05 62 2e 74 78 74  01
S  12 00 00 00 03  01 02  00
```

Inputs a server must refuse, and how:

| Input | Required result |
|---|---|
| First bytes `01 05 61 2e 74 78 74` (not a `HELLO`) | Close, nothing sent |
| `10 00 00 00 08 50 52 54 58 00 01 00 01` (magic "PRTX") | Close, nothing sent |
| `HELLO` with versions 3 to 9 | `12 00 00 00 03 00 04 01`, close |
| `34 00 01 00 01` … (a 65,537-byte `DATA`) | `12 00 00 00 03 00 02 01`, close, payload not read |
| `13 00 00 00 01 00` (`PING` with a payload) | `12 00 00 00 03 00 01 01`, close |
| A name `00 02 c0 af` (overlong `/`) | `MALFORMED_FRAME`, fatal |
| A path `00 04 61 2f 2f 62` (`a//b`), `00 02 2f 61` (`/a`) or `00 02 61 2f` (`a/`) | `INVALID_NAME`, not fatal |
| A path `00 06 61 2f 2e 2e 2f 62` (`a/../b`) | `INVALID_NAME`, not fatal |
| A path `00 03 61 5c 62` (`a\b`) | `INVALID_NAME`, not fatal |
| A path of 33 segments | `INVALID_NAME`, not fatal |
| A path field with `length` 4,097 | `MALFORMED_FRAME`, fatal |
| `DELETE` with `flags` = `01` | `MALFORMED_FRAME`, fatal |
| `LIST_PAGE` entry with `kind` = `03` (read by a client) | Malformed; the client closes |
| A name `00 0a 61 e2 80 ae 66 64 70 2e 65 78` (`a`, U+202E, `fdp.ex`) | `INVALID_NAME`, not fatal |
| A name `00 04 61 e2 80 8b` (`a`, U+200B) | `INVALID_NAME`, not fatal |
| A name `00 07 65 cc 81 2e 74 78 74` (`é.txt` in NFD) | Accepted; stored and listed as `00 06 c3 a9 2e 74 78 74` |
| `UPLOAD` with `flags` = `04` | `MALFORMED_FRAME`, fatal |
| `size` = `80 00 00 00 00 00 00 00` | `MALFORMED_FRAME`, fatal |
| `END` after 5 of 6 announced bytes | `MALFORMED_FRAME`, fatal |

## 12. How this document is checked

- Section 11 is the reference and the only copy of the examples: the Java tests, the reference
  server's tests and the second decoder read them from this file.
- A second decoder (`tools/second-decoder/`) and a second server (`tools/reference-server/`),
  both in Python and written from this document, are run against the Java code
  (`make check-decoders`, `make check-reference`). Where they disagreed, this document was made
  precise.
- Jazzer fuzzes the frame parser, seeded with section 11, for the property that it never
  allocates more than `MAX_PAYLOAD` and throws nothing but the malformed-frame exception.
- A Wireshark dissector written from section 4's table (`tools/wireshark/`) decodes a capture
  without errors only if the wire matches this document.
- Every MUST in sections 4 to 9 maps to a test in [conformance.md](conformance.md).
