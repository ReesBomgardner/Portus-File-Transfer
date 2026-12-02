# Fuzzing

Three Jazzer targets, in `test/portus/`:

| Target | What it fuzzes |
|---|---|
| `FrameParserFuzzer` | The frame parser: any bytes, as a server would read them |
| `ServerStateFuzzer` | A real server over TLS: uploads in pieces, resumed and corrupted, downloads, listings and stray frames, over several connections |
| `ClientReplyFuzzer` | The client reading whatever a server sends back |

`make test` runs each one briefly on its built-in seeds. For a real run, with
[Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) downloaded:

```sh
make fuzz JAZZER=~/jazzer/jazzer TARGET=ServerStateFuzzer FUZZ_ARGS="-max_total_time=3600"
```

The corpus grows in `build/fuzz/corpus-<target>`, and a finding is written to `build/fuzz/` as a
`crash-…` or `timeout-…` file. The server target writes files to disk for every input; set
`FUZZ_DIR` to a RAM disk to spare the system disk. 1 GB is enough for a run of any length: the
target starts its server afresh whenever the audit log passes 64 MB. On macOS:

```sh
diskutil erasevolume APFS PortusFuzz $(hdiutil attach -nomount ram://2097152)
make fuzz JAZZER=~/jazzer/jazzer TARGET=ServerStateFuzzer FUZZ_DIR=/Volumes/PortusFuzz FUZZ_ARGS="-max_total_time=28800"
diskutil eject PortusFuzz
```

Results: [`docs/testing.md`](../../docs/testing.md).
