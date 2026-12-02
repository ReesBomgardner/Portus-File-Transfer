package portus.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/**
 * The payload of every frame type (docs/protocol.md, sections 4 and 5): one record each, with
 * {@code parse} and {@code encode}. Parsing is strict: a payload has exactly one valid reading,
 * and anything else is {@link ErrorCode#MALFORMED_FRAME}. Nothing here allocates more than the
 * payload it was given.
 */
public final class Messages {
    public static final byte[] MAGIC = {0x50, 0x52, 0x54, 0x53}; // "PRTS"
    public static final int VERSION = 1;
    public static final int FLAG_OVERWRITE = 0x01;
    public static final int FLAG_RESUME = 0x02;
    public static final int FLAG_RECURSIVE = 0x04;
    public static final int KIND_FILE = 1;
    public static final int KIND_FOLDER = 2;
    public static final int ACCESS_READ_ONLY = 1;
    public static final int ACCESS_READ_WRITE = 2;
    public static final int SHA256_BYTES = 32;

    private Messages() {
    }

    // ------------------------------------------------------------------ handshake

    public record Hello(int minVersion, int maxVersion) {
        /** Throws {@link NotPortusException} if this isn't a HELLO at all (too short, wrong magic). */
        public static Hello parse(byte[] payload) throws NotPortusException, ProtocolException {
            if (payload.length < 8) throw new NotPortusException("HELLO payload of " + payload.length + " bytes");
            for (int i = 0; i < MAGIC.length; i++) {
                if (payload[i] != MAGIC[i]) throw new NotPortusException("wrong magic number");
            }
            In in = new In(payload);
            in.bytes(4, "magic");
            int min = in.u16("min_version");
            int max = in.u16("max_version");
            // Later versions may append fields; bytes after max_version are ignored (6.1, rule 3).
            if (min > max) throw malformed("HELLO min_version " + min + " is above max_version " + max);
            return new Hello(min, max);
        }

        public byte[] encode() {
            return new Out().bytes(MAGIC).u16(minVersion).u16(maxVersion).done();
        }
    }

    public record HelloOk(int version, int maxNameBytes, int idleTimeoutSeconds, long maxFileSize) {
        public static HelloOk parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            HelloOk m = new HelloOk(in.u16("version"), in.u16("max_name_bytes"), in.u16("idle_timeout_s"), in.u64("max_file_size"));
            in.end("HELLO_OK");
            return m;
        }

        public byte[] encode() {
            return new Out().u16(version).u16(maxNameBytes).u16(idleTimeoutSeconds).u64(maxFileSize).done();
        }
    }

    public record ErrorMessage(int code, boolean fatal) {
        public static ErrorMessage parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            ErrorMessage m = new ErrorMessage(in.u16("code"), in.bool("fatal"));
            in.end("ERROR");
            return m;
        }

        public byte[] encode() {
            return new Out().u16(code).u8(fatal ? 1 : 0).done();
        }
    }

    /** PING, PONG, OK and LIST_SHARES carry nothing. */
    public static void requireEmpty(FrameType type, byte[] payload) throws ProtocolException {
        if (payload.length != 0) throw malformed(type + " must have no payload, got " + payload.length + " bytes");
    }

    // ------------------------------------------------------------------ shares and listings

    public record ShareEntry(String name, int access, long capacity, long used) {
    }

    public record Shares(List<ShareEntry> shares) {
        public static Shares parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            int count = in.u16("count");
            List<ShareEntry> shares = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                String name = in.name("share name", false);
                int access = in.u8("access");
                if (access != ACCESS_READ_ONLY && access != ACCESS_READ_WRITE) throw malformed("access value " + access);
                shares.add(new ShareEntry(name, access, in.u64("capacity"), in.u64("used")));
            }
            in.end("SHARES");
            return new Shares(List.copyOf(shares));
        }

        public byte[] encode() {
            Out out = new Out().u16(shares.size());
            for (ShareEntry s : shares) out.name(s.name).u8(s.access).u64(s.capacity).u64(s.used);
            return out.done();
        }
    }

    /** {@code folder} is a path in the share, or "" for the share's own folder (7.3). */
    public record ListRequest(String share, String folder, String after, int limit) {
        /** A page of the share's own folder. */
        public ListRequest(String share, String after, int limit) {
            this(share, "", after, limit);
        }

        public static ListRequest parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            ListRequest m = new ListRequest(in.name("share", false), in.path("folder", true), in.name("after", true), in.u16("limit"));
            in.end("LIST");
            return m;
        }

        public byte[] encode() {
            return new Out().name(share).path(folder).name(after).u16(limit).done();
        }
    }

    /** An entry of a LIST_PAGE: a file, or a folder ({@code size} 0). */
    public record FileEntry(String name, boolean folder, long size, long modifiedMillis) {
        /** A file. */
        public FileEntry(String name, long size, long modifiedMillis) {
            this(name, false, size, modifiedMillis);
        }

        /** The bytes this entry takes in a LIST_PAGE. */
        public int encodedLength() {
            return 2 + Names.encode(name).length + 1 + 8 + 8;
        }
    }

    public record ListPage(boolean more, List<FileEntry> files) {
        /** Bytes of a LIST_PAGE before its first entry. */
        public static final int FIXED_BYTES = 3;

        public static ListPage parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            boolean more = in.bool("more");
            int count = in.u16("count");
            List<FileEntry> files = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                String name = in.name("name", false);
                int kind = in.u8("kind");
                if (kind != KIND_FILE && kind != KIND_FOLDER) throw malformed("kind value " + kind);
                files.add(new FileEntry(name, kind == KIND_FOLDER, in.u64("size"), in.i64("mtime")));
            }
            in.end("LIST_PAGE");
            return new ListPage(more, List.copyOf(files));
        }

        public byte[] encode() {
            Out out = new Out().u8(more ? 1 : 0).u16(files.size());
            for (FileEntry f : files) out.name(f.name).u8(f.folder ? KIND_FOLDER : KIND_FILE).u64(f.size).i64(f.modifiedMillis);
            return out.done();
        }
    }

    // ------------------------------------------------------------------ file operations

    /** {@code name} is a path (5.2); {@code flags} may hold {@link #FLAG_RECURSIVE}. */
    public record Delete(String share, String name, int flags) {
        public Delete(String share, String name) {
            this(share, name, 0);
        }

        public static Delete parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            Delete m = new Delete(in.name("share", false), in.path("path", false), in.flags("DELETE", FLAG_RECURSIVE));
            in.end("DELETE");
            return m;
        }

        public boolean recursive() {
            return (flags & FLAG_RECURSIVE) != 0;
        }

        public byte[] encode() {
            return new Out().name(share).path(name).u8(flags).done();
        }
    }

    public record Mkdir(String share, String path) {
        public static Mkdir parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            Mkdir m = new Mkdir(in.name("share", false), in.path("path", false));
            in.end("MKDIR");
            return m;
        }

        public byte[] encode() {
            return new Out().name(share).path(path).done();
        }
    }

    public record Rename(String share, String from, String to, int flags) {
        public static Rename parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            Rename m = new Rename(in.name("share", false), in.path("from", false), in.path("to", false),
                    in.flags("RENAME", FLAG_OVERWRITE));
            in.end("RENAME");
            return m;
        }

        public boolean overwrite() {
            return (flags & FLAG_OVERWRITE) != 0;
        }

        public byte[] encode() {
            return new Out().name(share).path(from).path(to).u8(flags).done();
        }
    }

    public record Download(String share, String name, long offset) {
        public static Download parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            Download m = new Download(in.name("share", false), in.path("path", false), in.u64("offset"));
            in.end("DOWNLOAD");
            return m;
        }

        public byte[] encode() {
            return new Out().name(share).path(name).u64(offset).done();
        }
    }

    public record DownloadOk(long size, long modifiedMillis) {
        public static DownloadOk parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            DownloadOk m = new DownloadOk(in.u64("size"), in.i64("mtime"));
            in.end("DOWNLOAD_OK");
            return m;
        }

        public byte[] encode() {
            return new Out().u64(size).i64(modifiedMillis).done();
        }
    }

    public record Upload(String share, String name, long size, int flags) {
        public static Upload parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            Upload m = new Upload(in.name("share", false), in.path("path", false), in.u64("size"),
                    in.flags("UPLOAD", FLAG_OVERWRITE | FLAG_RESUME));
            in.end("UPLOAD");
            return m;
        }

        public boolean overwrite() {
            return (flags & FLAG_OVERWRITE) != 0;
        }

        public boolean resume() {
            return (flags & FLAG_RESUME) != 0;
        }

        public byte[] encode() {
            return new Out().name(share).path(name).u64(size).u8(flags).done();
        }
    }

    public record UploadOk(long offset) {
        public static UploadOk parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            UploadOk m = new UploadOk(in.u64("offset"));
            in.end("UPLOAD_OK");
            return m;
        }

        public byte[] encode() {
            return new Out().u64(offset).done();
        }
    }

    /** A DATA payload is file content: any 1 to 65,536 bytes. */
    public static void requireDataLength(int length) throws ProtocolException {
        if (length == 0) throw malformed("DATA with no bytes");
    }

    public record End(byte[] sha256) {
        public static End parse(byte[] payload) throws ProtocolException {
            In in = new In(payload);
            End m = new End(in.bytes(SHA256_BYTES, "sha256"));
            in.end("END");
            return m;
        }

        public byte[] encode() {
            return sha256.clone();
        }
    }

    // ------------------------------------------------------------------ reading and writing fields

    static ProtocolException malformed(String reason) {
        return new ProtocolException(ErrorCode.MALFORMED_FRAME, reason);
    }

    /** Reads fields from a payload; every read is bounds-checked against what is left. */
    private static final class In {
        private final ByteBuffer buffer;

        In(byte[] payload) {
            buffer = ByteBuffer.wrap(payload);
        }

        private void need(int bytes, String field) throws ProtocolException {
            if (buffer.remaining() < bytes) {
                throw malformed("the payload ends inside " + field + " (" + buffer.remaining() + " of " + bytes + " bytes)");
            }
        }

        int u8(String field) throws ProtocolException {
            need(1, field);
            return buffer.get() & 0xFF;
        }

        int u16(String field) throws ProtocolException {
            need(2, field);
            return buffer.getShort() & 0xFFFF;
        }

        long u64(String field) throws ProtocolException {
            need(8, field);
            long value = buffer.getLong();
            if (value < 0) throw malformed(field + " is above 2^63-1");
            return value;
        }

        long i64(String field) throws ProtocolException {
            need(8, field);
            return buffer.getLong();
        }

        boolean bool(String field) throws ProtocolException {
            int value = u8(field);
            if (value > 1) throw malformed(field + " must be 0 or 1, got " + value);
            return value == 1;
        }

        int flags(String frame, int allowed) throws ProtocolException {
            int value = u8("flags");
            if ((value & ~allowed) != 0) throw malformed(String.format("%s flags 0x%02X has undefined bits set", frame, value));
            return value;
        }

        byte[] bytes(int count, String field) throws ProtocolException {
            need(count, field);
            byte[] out = new byte[count];
            buffer.get(out);
            return out;
        }

        String name(String field, boolean mayBeEmpty) throws ProtocolException {
            int length = u16(field + " length");
            if (length > Names.MAX_WIRE_BYTES) throw malformed(field + " is " + length + " bytes; the wire limit is " + Names.MAX_WIRE_BYTES);
            if (length == 0 && !mayBeEmpty) throw malformed(field + " is empty");
            String name = Names.decode(bytes(length, field));
            if (name == null) throw malformed(field + " is not valid UTF-8");
            return name;
        }

        /** A path field (5.2): the encoding of a name, up to 4,096 bytes. */
        String path(String field, boolean mayBeEmpty) throws ProtocolException {
            int length = u16(field + " length");
            if (length > Names.MAX_PATH_WIRE_BYTES) {
                throw malformed(field + " is " + length + " bytes; the wire limit for a path is " + Names.MAX_PATH_WIRE_BYTES);
            }
            if (length == 0 && !mayBeEmpty) throw malformed(field + " is empty");
            String path = Names.decode(bytes(length, field));
            if (path == null) throw malformed(field + " is not valid UTF-8");
            return path;
        }

        void end(String frame) throws ProtocolException {
            if (buffer.hasRemaining()) throw malformed(frame + " has " + buffer.remaining() + " bytes after its last field");
        }
    }

    private static final class Out {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        Out u8(int value) {
            bytes.write(value);
            return this;
        }

        Out u16(int value) {
            if (value < 0 || value > 0xFFFF) throw new IllegalArgumentException("not a u16: " + value);
            bytes.write(value >>> 8);
            bytes.write(value);
            return this;
        }

        Out u64(long value) {
            if (value < 0) throw new IllegalArgumentException("not a u64 below 2^63: " + value);
            return i64(value);
        }

        Out i64(long value) {
            bytes.writeBytes(ByteBuffer.allocate(8).putLong(value).array());
            return this;
        }

        Out bytes(byte[] value) {
            bytes.writeBytes(value);
            return this;
        }

        Out name(String value) {
            byte[] raw = Names.encode(value);
            if (raw.length > Names.MAX_WIRE_BYTES) throw new IllegalArgumentException("name of " + raw.length + " bytes");
            return u16(raw.length).bytes(raw);
        }

        Out path(String value) {
            byte[] raw = Names.encode(value);
            if (raw.length > Names.MAX_PATH_WIRE_BYTES) throw new IllegalArgumentException("path of " + raw.length + " bytes");
            return u16(raw.length).bytes(raw);
        }

        byte[] done() {
            return bytes.toByteArray();
        }
    }
}
