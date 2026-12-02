package portus;

import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Messages.*;
import portus.protocol.Names;
import portus.protocol.NotPortusException;
import portus.protocol.ProtocolException;
import portus.protocol.ErrorCode;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Prints what the Java codec makes of a buffer, one line per input line, in the format that
 * tools/second-decoder/decoder.py (written from the specification alone) also prints. Feeding
 * both the same input and comparing the output finds bugs in either and ambiguities in the
 * document. The line format is in tools/second-decoder/README.md.
 *
 * <p>{@link #describe} is also the fuzzing entry point: whatever the bytes, it must return a
 * line and never throw.
 */
public final class FrameDescribe {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.US_ASCII);
        for (String line; (line = in.readLine()) != null; ) {
            if (line.isBlank()) continue;
            out.println(describeLine(line));
        }
        out.flush();
    }

    static String describeLine(String line) {
        String[] parts = line.strip().split(" ", -1);
        String hex = parts.length == 2 ? parts[1] : "";
        if (parts.length > 2 || parts[0].length() != 1 || "CSN".indexOf(parts[0].charAt(0)) < 0
                || hex.length() % 2 != 0 || !hex.matches("[0-9a-fA-F]*")) {
            return "BADLINE";
        }
        byte[] bytes = HEX.parseHex(hex);
        return parts[0].equals("N") ? describeName(bytes) : describe(parts[0].charAt(0) == 'C', bytes);
    }

    /** A file name as a server announcing 255-byte names would store it. */
    static String describeName(byte[] raw) {
        if (raw.length == 0 || raw.length > Names.MAX_WIRE_BYTES) return "ERR MALFORMED_FRAME";
        String name = Names.decode(raw);
        if (name == null) return "ERR MALFORMED_FRAME";
        String normalized = Names.normalize(name);
        return Names.whyInvalid(normalized, 255) != null ? "ERR INVALID_NAME" : "NAME " + HEX.formatHex(Names.encode(normalized));
    }

    /** One buffer that should hold exactly one frame, sent by the client or by the server. */
    static String describe(boolean fromClient, byte[] buffer) {
        if (buffer.length < Frames.HEADER_BYTES) return "INCOMPLETE";
        long length = ((buffer[1] & 0xFFL) << 24) | ((buffer[2] & 0xFFL) << 16) | ((buffer[3] & 0xFFL) << 8) | (buffer[4] & 0xFFL);
        boolean hello = fromClient && (buffer[0] & 0xFF) == FrameType.HELLO.code;
        if (hello && (length < 8 || length > Frames.MAX_PAYLOAD)) return "CLOSE"; // section 6.1, rule 2
        Frames.Header header;
        try {
            header = Frames.parseHeader(Arrays.copyOf(buffer, Frames.HEADER_BYTES));
        } catch (ProtocolException e) {
            return "ERR " + e.error;
        }
        FrameType type = header.type();
        if (fromClient ? !type.sentByClient() : !type.sentByServer()) return "ERR " + ErrorCode.UNEXPECTED_FRAME;
        if (buffer.length < Frames.HEADER_BYTES + header.length()) return "INCOMPLETE";
        if (buffer.length > Frames.HEADER_BYTES + header.length()) return "EXTRA";
        byte[] payload = Arrays.copyOfRange(buffer, Frames.HEADER_BYTES, buffer.length);
        try {
            return "OK " + type + fields(type, payload);
        } catch (NotPortusException e) {
            return "CLOSE";
        } catch (ProtocolException e) {
            return "ERR " + e.error;
        }
    }

    private static String fields(FrameType type, byte[] payload) throws NotPortusException, ProtocolException {
        switch (type) {
            case HELLO -> {
                Hello m = Hello.parse(payload);
                return " min=" + m.minVersion() + " max=" + m.maxVersion();
            }
            case HELLO_OK -> {
                HelloOk m = HelloOk.parse(payload);
                return " version=" + m.version() + " max_name_bytes=" + m.maxNameBytes() + " idle_timeout_s="
                        + m.idleTimeoutSeconds() + " max_file_size=" + m.maxFileSize();
            }
            case ERROR -> {
                ErrorMessage m = ErrorMessage.parse(payload);
                return " code=" + m.code() + " fatal=" + (m.fatal() ? 1 : 0);
            }
            case PING, PONG, OK, LIST_SHARES -> {
                Messages.requireEmpty(type, payload);
                return "";
            }
            case SHARES -> {
                Shares m = Shares.parse(payload);
                StringBuilder s = new StringBuilder(" count=" + m.shares().size());
                for (ShareEntry e : m.shares()) {
                    s.append(" [name=").append(hex(e.name())).append(" access=").append(e.access())
                            .append(" capacity=").append(e.capacity()).append(" used=").append(e.used()).append(']');
                }
                return s.toString();
            }
            case LIST -> {
                ListRequest m = ListRequest.parse(payload);
                return " share=" + hex(m.share()) + " folder=" + hex(m.folder()) + " after=" + hex(m.after()) + " limit=" + m.limit();
            }
            case LIST_PAGE -> {
                ListPage m = ListPage.parse(payload);
                StringBuilder s = new StringBuilder(" more=" + (m.more() ? 1 : 0) + " count=" + m.files().size());
                for (FileEntry e : m.files()) {
                    s.append(" [name=").append(hex(e.name())).append(" kind=").append(e.folder() ? 2 : 1).append(" size=").append(e.size())
                            .append(" mtime=").append(e.modifiedMillis()).append(']');
                }
                return s.toString();
            }
            case DELETE -> {
                Delete m = Delete.parse(payload);
                return " share=" + hex(m.share()) + " name=" + hex(m.name()) + " flags=" + m.flags();
            }
            case MKDIR -> {
                Mkdir m = Mkdir.parse(payload);
                return " share=" + hex(m.share()) + " path=" + hex(m.path());
            }
            case RENAME -> {
                Rename m = Rename.parse(payload);
                return " share=" + hex(m.share()) + " from=" + hex(m.from()) + " to=" + hex(m.to()) + " flags=" + m.flags();
            }
            case DOWNLOAD -> {
                Download m = Download.parse(payload);
                return " share=" + hex(m.share()) + " name=" + hex(m.name()) + " offset=" + m.offset();
            }
            case DOWNLOAD_OK -> {
                DownloadOk m = DownloadOk.parse(payload);
                return " size=" + m.size() + " mtime=" + m.modifiedMillis();
            }
            case UPLOAD -> {
                Upload m = Upload.parse(payload);
                return " share=" + hex(m.share()) + " name=" + hex(m.name()) + " size=" + m.size() + " flags=" + m.flags();
            }
            case UPLOAD_OK -> {
                return " offset=" + UploadOk.parse(payload).offset();
            }
            case DATA -> {
                Messages.requireDataLength(payload.length);
                return " len=" + payload.length;
            }
            case END -> {
                return " sha256=" + HEX.formatHex(End.parse(payload).sha256());
            }
        }
        throw new IllegalStateException();
    }

    private static String hex(String name) {
        return HEX.formatHex(Names.encode(name));
    }
}
