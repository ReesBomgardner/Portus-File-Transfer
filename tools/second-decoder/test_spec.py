import subprocess, sys
h = lambda s: s.replace(" ", "").replace("\n", "")
sha = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
T = [
 ("C", "10 00 00 00 08  50 52 54 53  00 01  00 01", "OK HELLO min=1 max=1"),
 ("S", "11 00 00 00 0e  00 01  00 ff  01 2c  00 00 00 00 40 00 00 00", "OK HELLO_OK version=1 max_name_bytes=255 idle_timeout_s=300 max_file_size=1073741824"),
 ("C", "22 00 00 00 0d  00 05 66 69 6c 65 73  00 00  00 00  00 00", "OK LIST share=66696c6573 folder= after= limit=0"),
 ("S", """23 00 00 00 52  00  00 03
     00 05 53 68 6f 77 73                       02  00 00 00 00 00 00 00 00  00 00 01 9a 70 38 28 c0
     00 05 61 2e 74 78 74                       01  00 00 00 00 00 00 00 06  00 00 01 9a 70 36 54 00
     00 0c 72 c3 a9 73 75 6d c3 a9 2e 70 64 66  01  00 00 00 01 40 00 00 00  00 00 01 9a 70 37 3e 60""",
  "OK LIST_PAGE more=0 count=3 [name=53686f7773 kind=2 size=0 mtime=1762819320000] [name=612e747874 kind=1 size=6 mtime=1762819200000] [name=72c3a973756dc3a92e706466 kind=1 size=5368709120 mtime=1762819260000]"),
 ("C", "22 00 00 00 12  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00 00  00 00", "OK LIST share=66696c6573 folder=53686f7773 after= limit=0"),
 ("C", "26 00 00 00 1d  00 05 66 69 6c 65 73  00 14 53 68 6f 77 73 2f 46 69 72 65 66 6c 79 20 28 32 30 30 32 29",
  "OK MKDIR share=66696c6573 path=53686f77732f46697265666c7920283230303229"),
 ("C", "25 00 00 00 1c  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 0b 53 68 6f 77 73 2f 61 2e 74 78 74  00",
  "OK RENAME share=66696c6573 from=612e747874 to=53686f77732f612e747874 flags=0"),
 ("C", "24 00 00 00 0f  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00", "OK DELETE share=66696c6573 name=53686f7773 flags=0"),
 ("S", "12 00 00 00 03  01 0c  00", "OK ERROR code=268 fatal=0"),
 ("C", "24 00 00 00 0f  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  04", "OK DELETE share=66696c6573 name=53686f7773 flags=4"),
 ("C", "25 00 00 00 1a  00 05 66 69 6c 65 73  00 05 53 68 6f 77 73  00 09 53 68 6f 77 73 2f 4f 6c 64  00",
  "OK RENAME share=66696c6573 from=53686f7773 to=53686f77732f4f6c64 flags=0"),
 ("S", "12 00 00 00 03  01 0d  00", "OK ERROR code=269 fatal=0"),
 ("C", "32 00 00 00 17  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 00 00 00 00 00 00 06  02", "OK UPLOAD share=66696c6573 name=612e747874 size=6 flags=2"),
 ("S", "33 00 00 00 08  00 00 00 00 00 00 00 00", "OK UPLOAD_OK offset=0"),
 ("C", "34 00 00 00 06  68 65 6c 6c 6f 0a", "OK DATA len=6"),
 ("C", "35 00 00 00 20" + sha, "OK END sha256=" + sha),
 ("S", "15 00 00 00 00", "OK OK"),
 ("C", "30 00 00 00 16  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 00 00 00 00 00 00 04", "OK DOWNLOAD share=66696c6573 name=612e747874 offset=4"),
 ("S", "31 00 00 00 10  00 00 00 00 00 00 00 06  00 00 01 9a 70 36 54 00", "OK DOWNLOAD_OK size=6 mtime=1762819200000"),
 ("S", "34 00 00 00 02  6f 0a", "OK DATA len=2"),
 ("S", "35 00 00 00 20" + sha, "OK END sha256=" + sha),
 ("C", "25 00 00 00 16  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 05 62 2e 74 78 74  01", "OK RENAME share=66696c6573 from=612e747874 to=622e747874 flags=1"),
 ("S", "12 00 00 00 03  01 02  00", "OK ERROR code=258 fatal=0"),
 # refusal table
 ("C", "01 05 61 2e 74 78 74", "ERR FRAME_TOO_LARGE"),  # spec table: Close; needs AWAIT_HELLO state, this decoder reads non-HELLO types as READY
 ("C", "10 00 00 00 08 50 52 54 58 00 01 00 01", "CLOSE"),
 ("C", "10 00 00 00 08 50 52 54 53 00 03 00 09", "OK HELLO min=3 max=9"),  # spec table: UNSUPPORTED_VERSION, a server decision on a well-formed frame
 ("S", "12 00 00 00 03 00 04 01", "OK ERROR code=4 fatal=1"),
 ("C", "34 00 01 00 01", "ERR FRAME_TOO_LARGE"),
 ("S", "12 00 00 00 03 00 02 01", "OK ERROR code=2 fatal=1"),
 ("C", "13 00 00 00 01 00", "ERR MALFORMED_FRAME"),
 ("S", "12 00 00 00 03 00 01 01", "OK ERROR code=1 fatal=1"),
 ("C", "24 00 00 00 0c 00 05 66 69 6c 65 73 00 02 c0 af 00", "ERR MALFORMED_FRAME"),
 ("C", "24 00 00 00 0d 00 05 66 69 6c 65 73 00 03 61 2f 62 01", "ERR MALFORMED_FRAME"),
 ("N", "c0 af", "ERR MALFORMED_FRAME"),
 ("N", "61 2f 62", "ERR INVALID_NAME"),
 ("N", "61 e2 80 ae 66 64 70 2e 65 78", "ERR INVALID_NAME"),
 ("N", "61 e2 80 8b", "ERR INVALID_NAME"),
 ("N", "65 cc 81 2e 74 78 74", "NAME c3a92e747874"),
 ("C", "32 00 00 00 17  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 00 00 00 00 00 00 06  04", "ERR MALFORMED_FRAME"),
 ("C", "32 00 00 00 17  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  80 00 00 00 00 00 00 00  00", "ERR MALFORMED_FRAME"),
 # extra self-checks
 ("C", "", "INCOMPLETE"), ("C", "13 00 00 00 00 00", "EXTRA"), ("C", "34 00 00 00 06 68", "INCOMPLETE"),
 ("C", "11 00 00 00 0e", "ERR UNEXPECTED_FRAME"), ("S", "13 00 00 00 00", "ERR UNEXPECTED_FRAME"),
 ("C", "99 00 01 00 01", "ERR FRAME_TOO_LARGE"), ("C", "99 00 00 00 00", "ERR UNEXPECTED_FRAME"),
 ("C", "34 00 00 00 00", "ERR MALFORMED_FRAME"), ("C", "10 00 00 00 0a 50 52 54 53 00 01 00 01 ff ff", "OK HELLO min=1 max=1"),
 ("C", "10 00 00 00 08 50 52 54 53 00 03 00 02", "ERR MALFORMED_FRAME"), ("C", "10 00 00 00 04 50 52 54 53", "CLOSE"),
 ("S", "21 00 00 00 02 00 00", "OK SHARES count=0"),
 ("S", "21 00 00 00 16 00 01 00 01 61 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05", "OK SHARES count=1 [name=61 access=2 capacity=0 used=5]"),
 ("S", "31 00 00 00 10  00 00 00 00 00 00 00 06  ff ff ff ff ff ff ff ff", "OK DOWNLOAD_OK size=6 mtime=-1"),
 ("C", "25 00 00 00 16  00 05 66 69 6c 65 73  00 05 61 2e 74 78 74  00 05 62 2e 74 78 74  02", "ERR MALFORMED_FRAME"),
 ("N", "", "ERR MALFORMED_FRAME"), ("N", "2e 61", "ERR INVALID_NAME"), ("N", "61"*256, "ERR INVALID_NAME"),
 ("N", "61"*1025, "ERR MALFORMED_FRAME"), ("N", "ed a0 80", "ERR MALFORMED_FRAME"), ("N", "61 00", "ERR INVALID_NAME"),
 # 5.1 rule 5, the exact set
 ("N", "61 e2 81 a0", "ERR INVALID_NAME"), ("N", "61 ef bb bf", "ERR INVALID_NAME"), ("N", "ef bb bf 61", "ERR INVALID_NAME"),
 ("N", "61 e2 80 8c", "NAME 61e2808c"), ("N", "61 e2 80 8d", "NAME 61e2808d"), ("N", "61 e2 80 8e", "NAME 61e2808e"),
 ("N", "61 e2 80 8f", "NAME 61e2808f"), ("N", "61 d8 9c", "NAME 61d89c"), ("N", "61 c2 ad", "NAME 61c2ad"),
 ("N", "61 e2 81 a1", "NAME 61e281a1"), ("N", "61 e2 81 a5", "NAME 61e281a5"), ("N", "61 e2 81 a6", "ERR INVALID_NAME"),
 ("N", "61 c2 9f", "ERR INVALID_NAME"), ("N", "61 c2 a0", "NAME 61c2a0"), ("N", "61 e2 80 a8", "ERR INVALID_NAME"),
 ("N", "61 5c 62", "ERR INVALID_NAME"), ("N", "61 2e", "NAME 612e"),
 # 6.1 rule 2 before section 4; section 4 rules 5-6 in both directions
 ("C", "10 00 01 00 01", "CLOSE"), ("C", "10 00 00 00 07", "CLOSE"), ("C", "10 00 00 00 00", "CLOSE"),
 ("C", "10 00 00 00 08 50 52 54 58", "INCOMPLETE"),
 ("S", "10 00 01 00 01", "ERR FRAME_TOO_LARGE"), ("S", "10 00 00 00 04", "ERR UNEXPECTED_FRAME"),
 ("S", "99 00 01 00 01", "ERR FRAME_TOO_LARGE"), ("S", "22 00 01 00 00", "ERR UNEXPECTED_FRAME"),
 ("S", "14 00 00 00 01 00", "ERR MALFORMED_FRAME"), ("S", "34 00 00 00 00", "ERR MALFORMED_FRAME"),
 # section 2: every u64, either direction; i64 unrestricted
 ("S", "11 00 00 00 0e  00 01  00 ff  01 2c  80 00 00 00 00 00 00 00", "ERR MALFORMED_FRAME"),
 ("S", "11 00 00 00 0e  00 01  00 ff  01 2c  7f ff ff ff ff ff ff ff", "OK HELLO_OK version=1 max_name_bytes=255 idle_timeout_s=300 max_file_size=9223372036854775807"),
 ("S", "33 00 00 00 08  ff ff ff ff ff ff ff ff", "ERR MALFORMED_FRAME"),
 ("S", "31 00 00 00 10  00 00 00 00 00 00 00 06  80 00 00 00 00 00 00 00", "OK DOWNLOAD_OK size=6 mtime=-9223372036854775808"),
 # section 4 rule 7: sender obligations are not malformed; 5.1 rules 1-3 apply to server names too
 ("S", "11 00 00 00 0e  00 07  00 01  01 2c  00 00 00 00 40 00 00 00", "OK HELLO_OK version=7 max_name_bytes=1 idle_timeout_s=300 max_file_size=1073741824"),
 ("S", "12 00 00 00 03 00 01 00", "OK ERROR code=1 fatal=0"), ("S", "12 00 00 00 03 00 01 02", "ERR MALFORMED_FRAME"),
 ("S", "21 00 00 00 15 00 01 00 00 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05", "ERR MALFORMED_FRAME"),
 ("S", "21 00 00 00 16 00 01 00 01 61 03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05", "ERR MALFORMED_FRAME"),
 ("S", "23 00 00 00 19 00 00 01 00 03 61 2f 62 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00", "OK LIST_PAGE more=0 count=1 [name=612f62 kind=1 size=0 mtime=0]"),
 ("S", "23 00 00 00 17 00 00 01 00 01 61 03" + " 00"*16, "ERR MALFORMED_FRAME"),
 ("S", "23 00 00 00 03 02 00 00", "ERR MALFORMED_FRAME"),
 # 5.1 rule 12: a long share name is not a syntax error; 5.2 flags
 ("C", "24 00 00 00 48 00 41 " + "61"*65 + " 00 02 61 62 00", "OK DELETE share=" + "61"*65 + " name=6162 flags=0"),
 ("C", "24 00 00 00 07 00 02 61 62 00 00 00 00", "EXTRA"), ("C", "24 00 00 00 07 00 02 61 62 00 00 00", "ERR MALFORMED_FRAME"),
 # 5.2 rule 2: a path field may be 4,096 bytes, not 4,097; a name field stays at 1,024
 ("C", "26 00 00 10 05 00 01 61 10 00 " + "61"*4096, "OK MKDIR share=61 path=" + "61"*4096),
 ("C", "26 00 00 10 06 00 01 61 10 01 " + "61"*4097, "ERR MALFORMED_FRAME"),
 ("C", "26 00 00 04 06 04 01 " + "61"*1025 + " 00 01 61", "ERR MALFORMED_FRAME"),
 ("C", "32 00 00 00 0f  00 01 61  00 01 62  00 00 00 00 00 00 00 06  03", "OK UPLOAD share=61 name=62 size=6 flags=3"),
]
inp = "".join("%s %s\n" % (k, h(x)) for k, x, _ in T)
out = subprocess.run([sys.executable, __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)), "decoder.py")], input=inp, capture_output=True, text=True).stdout.splitlines()
assert len(out) == len(T), (len(out), len(T))
bad = 0
for (k, x, exp), got in zip(T, out):
    if exp != got:
        bad += 1; print("DIFF", k, h(x)[:60], "| spec:", exp, "| got:", got)
print(len(T), "cases,", bad, "differ")
sys.exit(1 if bad else 0)
