package portus.workbench.protocol;

import portus.workbench.model.DissectedFrame;
import portus.protocol.SafeText;
import portus.protocol.FrameTap;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.ErrorCode;
import portus.workbench.model.ByteSizes;
import portus.workbench.model.DissectedFrame.Direction;
import portus.workbench.model.DissectedFrame.FrameSegment;
import portus.workbench.model.DissectedFrame.SegmentKind;

import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/**
 * Frames for the inspector: each frame the client sent or read, divided into its
 * fields as section 4 of the specification lays them out.
 *
 * <p>It is a reader of its own, not the client's parser asked again: it has to say where each
 * field lies in the bytes, and it has to keep going where the client would stop. Bytes that do
 * not fit a frame's layout are shown as they are and marked unparsed; nothing here throws.
 * {@code WorkbenchEngineTest} holds it to the specification's own examples and to what the
 * client's parser reads from the same bytes.
 *
 * <p>Two things it never shows. File content: the inspector is not given it, so a {@code DATA}
 * frame is its five-byte header and a count. And a name as the server wrote it: control and
 * direction-changing characters in a name are shown escaped (specification 5.1).
 */
public final class FrameDissector {
    private FrameDissector() {
    }

    /** Entries of a listing shown field by field; the rest of a long one is counted, not listed. */
    private static final int MAX_ENTRIES = 40;

    /**
     * @param payload the frame's payload, or null for {@code DATA}, whose content is not shown
     * @param length  the payload length the header declared
     */
    public static DissectedFrame dissect(int sequence, FrameTap.Direction direction, FrameType type, int length, byte[] payload) {
        byte[] body = payload == null ? new byte[0] : payload;
        byte[] bytes = new byte[Frames.HEADER_BYTES + body.length];
        bytes[0] = (byte) type.code;
        bytes[1] = (byte) (length >>> 24);
        bytes[2] = (byte) (length >>> 16);
        bytes[3] = (byte) (length >>> 8);
        bytes[4] = (byte) length;
        System.arraycopy(body, 0, bytes, Frames.HEADER_BYTES, body.length);

        Fields fields = new Fields(bytes);
        fields.add("TYPE", "type", SegmentKind.FRAME_TYPE, 1, String.format("%s (0x%02X)", type, type.code), "Section 4: one byte");
        fields.add("LENGTH", "length", SegmentKind.FRAME_LENGTH, 4, String.format(Locale.ROOT, "%,d B", length), "Section 4: payload bytes, at most 65,536");
        String summary;
        try {
            summary = payload == null ? data(1, length) : body(type, fields);
        } catch (IndexOutOfBoundsException shortFrame) {
            summary = type + ": the payload ends before its layout does";
        }
        fields.rest();
        return new DissectedFrame(sequence, Instant.now(), direction == FrameTap.Direction.SENT ? Direction.TX : Direction.RX,
                type.name(), String.format("0x%02X %s", type.code, type), summary,
                (long) Frames.HEADER_BYTES + length, bytes, fields.segments, type == FrameType.ERROR);
    }

    /**
     * One entry for a run of {@code DATA} frames: how many and how much. The bytes shown are the
     * header of the first; the content is not the inspector's to hold.
     */
    public static DissectedFrame dissectDataRun(int sequence, FrameTap.Direction direction, int frames, long contentBytes, int firstLength) {
        DissectedFrame first = dissect(sequence, direction, FrameType.DATA, firstLength, null);
        return new DissectedFrame(sequence, first.timestamp(), first.direction(), FrameType.DATA.name(),
                String.format("0x%02X DATA × %,d", FrameType.DATA.code, frames), data(frames, contentBytes),
                contentBytes + (long) frames * Frames.HEADER_BYTES, first.capturedBytes(), first.segments(), false);
    }

    private static String data(int frames, long contentBytes) {
        return String.format(Locale.ROOT, "%,d B of file content in %,d %s (not shown: the inspector is given headers only)",
                contentBytes, frames, frames == 1 ? "frame" : "frames");
    }

    private static String body(FrameType type, Fields f) {
        switch (type) {
            case HELLO -> {
                String magic = f.raw("MAGIC", "magic", SegmentKind.MAGIC, 4, "Section 6.1: \"PRTS\"");
                int min = f.u16("MIN_VERSION", "min_version", "Section 6.1"), max = f.u16("MAX_VERSION", "max_version", "Section 6.1");
                return "HELLO " + magic + ", versions " + min + " to " + max;
            }
            case HELLO_OK -> {
                int version = f.u16("VERSION", "version", "Section 6.1: the version chosen");
                int names = f.u16("MAX_NAME_BYTES", "max_name_bytes", "Section 5.1, rule 4");
                int idle = f.u16("IDLE_TIMEOUT_S", "idle_timeout_s", "Section 9");
                long file = f.u64("MAX_FILE_SIZE", "max_file_size", "Section 6.1: the largest upload accepted");
                return String.format(Locale.ROOT, "HELLO_OK version %d, names to %,d B, idle %d s, files to %s", version, names, idle, ByteSizes.format(file));
            }
            case ERROR -> {
                int code = f.error();
                int fatal = f.u8("FATAL", "fatal", "Section 8: 1 if the server closes the connection");
                ErrorCode known = ErrorCode.lookup(code);
                return "ERROR " + (known == null ? String.format("unknown code 0x%04X", code) : known.name()) + (fatal == 1 ? ", connection closed" : ", connection stays open");
            }
            case PING, PONG, OK, LIST_SHARES -> {
                return type.name();
            }
            case SHARES -> {
                int count = f.u16("COUNT", "count", "Section 7.2");
                List<String> names = new ArrayList<>();
                for (int i = 0; i < count && f.more(); i++) {
                    if (i == MAX_ENTRIES) {
                        f.remaining("MORE", "Section 7.2: " + (count - i) + " further shares");
                        break;
                    }
                    names.add(f.name("SHARE", "share", "Section 5.1"));
                    int access = f.u8("ACCESS", "access", "Section 5.3: 1 read-only, 2 read-write");
                    f.u64("CAPACITY", "capacity", "Section 7.2: 0 means none");
                    f.u64("USED", "used", "Section 7.2");
                    names.set(names.size() - 1, names.get(names.size() - 1) + (access == Messages.ACCESS_READ_WRITE ? " (rw)" : " (ro)"));
                }
                return "SHARES " + count + ": " + String.join(", ", names);
            }
            case LIST -> {
                String share = f.name("SHARE", "share", "Section 5.1");
                String folder = f.path("FOLDER", "folder", "Section 7.3: empty means the share's own folder");
                String after = f.name("AFTER", "after", "Section 7.3: empty means from the start");
                int limit = f.u16("LIMIT", "limit", "Section 7.3: 0 means as many as fit");
                return "LIST " + share + "/" + (folder.equals("\"\"") ? "" : folder) + " after " + after + (limit == 0 ? "" : ", at most " + limit);
            }
            case LIST_PAGE -> {
                int more = f.u8("MORE", "more", "Section 7.3: 1 if entries remain"), count = f.u16("COUNT", "count", "Section 7.3");
                for (int i = 0; i < count && f.more(); i++) {
                    if (i == MAX_ENTRIES) {
                        f.remaining("MORE_ENTRIES", "Section 7.3: " + (count - i) + " further entries");
                        break;
                    }
                    f.name("NAME", "name", "Section 5.1");
                    f.u8("KIND", "kind", "Section 5.3: 1 file, 2 folder");
                    f.u64("SIZE", "size", "Section 5.3: 0 for a folder");
                    f.i64("MTIME", "mtime", "Section 5.3: milliseconds since 1970");
                }
                return String.format(Locale.ROOT, "LIST_PAGE %,d %s%s", count, count == 1 ? "entry" : "entries", more == 1 ? ", more to come" : "");
            }
            case DELETE -> {
                String share = f.name("SHARE", "share", "Section 5.1"), path = f.path("PATH", "path", "Section 5.2");
                int flags = f.u8("FLAGS", "flags", "Section 5.3: bit 2 RECURSIVE");
                return "DELETE " + share + "/" + path + flagWords(flags);
            }
            case MKDIR -> {
                return "MKDIR " + f.name("SHARE", "share", "Section 5.1") + "/" + f.path("PATH", "path", "Section 5.2");
            }
            case RENAME -> {
                String share = f.name("SHARE", "share", "Section 5.1"), from = f.path("FROM", "from", "Section 5.2"), to = f.path("TO", "to", "Section 5.2");
                int flags = f.u8("FLAGS", "flags", "Section 5.3: bit 0 OVERWRITE");
                return "RENAME " + share + "/" + from + " to " + to + flagWords(flags);
            }
            case DOWNLOAD -> {
                String share = f.name("SHARE", "share", "Section 5.1"), name = f.path("PATH", "path", "Section 5.2");
                long offset = f.u64("OFFSET", "offset", "Section 7.5: bytes already held");
                return "DOWNLOAD " + share + "/" + name + (offset == 0 ? "" : String.format(Locale.ROOT, " from byte %,d", offset));
            }
            case DOWNLOAD_OK -> {
                long size = f.u64("SIZE", "size", "Section 7.5");
                f.i64("MTIME", "mtime", "Section 5.3: milliseconds since 1970");
                return String.format(Locale.ROOT, "DOWNLOAD_OK %,d B", size);
            }
            case UPLOAD -> {
                String share = f.name("SHARE", "share", "Section 5.1"), name = f.path("PATH", "path", "Section 5.2");
                long size = f.u64("SIZE", "size", "Section 7.6");
                int flags = f.u8("FLAGS", "flags", "Section 5.3: bit 0 OVERWRITE, bit 1 RESUME");
                return String.format(Locale.ROOT, "UPLOAD %s/%s, %,d B%s", share, name, size, flagWords(flags));
            }
            case UPLOAD_OK -> {
                long offset = f.u64("OFFSET", "offset", "Section 7.6: bytes the server already holds");
                return offset == 0 ? "UPLOAD_OK from the start" : String.format(Locale.ROOT, "UPLOAD_OK from byte %,d", offset);
            }
            case END -> {
                f.raw("SHA256", "sha256", SegmentKind.SHA256, 32, "Section 5.3: of the whole file");
                return "END with the SHA-256 of the whole file";
            }
            default -> {
                return type.name();
            }
        }
    }

    private static String flagWords(int flags) {
        String words = ((flags & Messages.FLAG_OVERWRITE) != 0 ? ", OVERWRITE" : "") + ((flags & Messages.FLAG_RESUME) != 0 ? ", RESUME" : "")
                + ((flags & Messages.FLAG_RECURSIVE) != 0 ? ", RECURSIVE" : "");
        int known = Messages.FLAG_OVERWRITE | Messages.FLAG_RESUME | Messages.FLAG_RECURSIVE;
        return (flags & ~known) != 0 ? words + String.format(", unknown bits 0x%02X", flags) : words;
    }

    /** A name as it may be shown: quoted, with anything that could act on a display escaped. */
    private static String shown(byte[] utf8) {
        try {
            String name = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(utf8)).toString();
            return "\"" + SafeText.escape(name) + "\"";
        } catch (CharacterCodingException notUtf8) {
            return "not UTF-8: " + HexFormat.of().formatHex(utf8, 0, Math.min(utf8.length, 16));
        }
    }

    /** Walks a frame's bytes, cutting one field after another. */
    private static final class Fields {
        final byte[] bytes;
        final List<FrameSegment> segments = new ArrayList<>();
        int at;

        Fields(byte[] bytes) {
            this.bytes = bytes;
        }

        boolean more() {
            return at < bytes.length;
        }

        private byte[] take(int n) {
            if (n < 0 || at + n > bytes.length) throw new IndexOutOfBoundsException();
            byte[] part = java.util.Arrays.copyOfRange(bytes, at, at + n);
            at += n;
            return part;
        }

        void add(String label, String field, SegmentKind kind, int n, String decoded, String note) {
            int offset = at;
            byte[] part = take(n);
            segments.add(new FrameSegment(label, field, kind, offset, n, part, DissectedFrame.toHexBytes(part, 0, n, 10), decoded, note));
        }

        private long number(int n) {
            long value = 0;
            for (int i = 0; i < n; i++) value = (value << 8) | (bytes[at + i] & 0xFFL);
            return value;
        }

        int u8(String label, String field, String note) {
            if (at + 1 > bytes.length) throw new IndexOutOfBoundsException();
            int value = (int) number(1);
            add(label, field, SegmentKind.U8, 1, String.valueOf(value), note);
            return value;
        }

        int u16(String label, String field, String note) {
            if (at + 2 > bytes.length) throw new IndexOutOfBoundsException();
            int value = (int) number(2);
            add(label, field, SegmentKind.U16, 2, String.format(Locale.ROOT, "%,d", value), note);
            return value;
        }

        long u64(String label, String field, String note) {
            if (at + 8 > bytes.length) throw new IndexOutOfBoundsException();
            long value = number(8);
            add(label, field, SegmentKind.U64, 8, value < 0 ? "above 2^63 − 1 (malformed)" : String.format(Locale.ROOT, "%,d", value), note);
            return value;
        }

        void i64(String label, String field, String note) {
            if (at + 8 > bytes.length) throw new IndexOutOfBoundsException();
            long value = number(8);
            String when;
            try {
                when = Instant.ofEpochMilli(value).toString();
            } catch (java.time.DateTimeException outOfRange) {
                when = String.valueOf(value);
            }
            add(label, field, SegmentKind.I64, 8, when, note);
        }

        int error() {
            if (at + 2 > bytes.length) throw new IndexOutOfBoundsException();
            int code = (int) number(2);
            ErrorCode known = ErrorCode.lookup(code);
            add("CODE", "code", SegmentKind.ERROR_CODE, 2, known == null ? String.format("unknown (0x%04X)", code) : String.format("%s (0x%04X)", known, code), "Section 8");
            return code;
        }

        String raw(String label, String field, SegmentKind kind, int n, String note) {
            if (at + n > bytes.length) throw new IndexOutOfBoundsException();
            byte[] part = java.util.Arrays.copyOfRange(bytes, at, at + n);
            String decoded = kind == SegmentKind.MAGIC ? shown(part) : HexFormat.of().formatHex(part);
            add(label, field, kind, n, decoded, note);
            return decoded;
        }

        /** A name: its two-byte length, then its bytes. Returns it as it may be shown. */
        String name(String label, String field, String note) {
            return text(label, field, note, "Section 5.1: at most 1,024");
        }

        /** A path: encoded as a name, with segments joined by "/". */
        String path(String label, String field, String note) {
            return text(label, field, note, "Section 5.2: at most 4,096");
        }

        private String text(String label, String field, String note, String lengthNote) {
            if (at + 2 > bytes.length) throw new IndexOutOfBoundsException();
            int length = (int) number(2);
            add(label + "_LEN", field + ".length", SegmentKind.NAME_LENGTH, 2, length + " B", lengthNote);
            if (length == 0) return "\"\"";
            if (at + length > bytes.length) throw new IndexOutOfBoundsException();
            String decoded = shown(java.util.Arrays.copyOfRange(bytes, at, at + length));
            add(label, field, SegmentKind.NAME, length, decoded, note);
            return decoded;
        }

        /** Everything left, as one field that is counted and not divided. */
        void remaining(String label, String note) {
            int n = bytes.length - at;
            if (n > 0) add(label, "…", SegmentKind.MORE_ENTRIES, n, String.format(Locale.ROOT, "%,d B", n), note);
        }

        /** Bytes no field claimed: a layout that does not match, shown as it is. */
        void rest() {
            int n = bytes.length - at;
            if (n > 0) add("UNPARSED", "?", SegmentKind.UNPARSED, n, String.format(Locale.ROOT, "%,d B", n), "Not part of this frame's layout (section 4, rule 3)");
        }
    }
}
