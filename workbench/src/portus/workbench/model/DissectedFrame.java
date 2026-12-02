package portus.workbench.model;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * One protocol message as the inspector shows it: its bytes and the fields they divide into.
 * The bytes are the frame as the client wrote or read it, inside TLS: what crossed the socket
 * was that, encrypted. A {@code DATA} frame is shown as its header alone.
 */
public record DissectedFrame(
        int sequenceId,
        Instant timestamp,
        Direction direction,
        String operationName,
        String badgeText,
        String summary,
        long totalWireBytes,
        byte[] capturedBytes,
        List<FrameSegment> segments,
        boolean isErrorFrame
) {
    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    public enum Direction {
        TX("TX → SERVER", "Client → Server"),
        RX("RX ← SERVER", "Server → Client");

        public final String badge;
        public final String description;

        Direction(String badge, String description) {
            this.badge = badge;
            this.description = description;
        }
    }

    public enum SegmentKind {
        ERROR_CODE("Error code"),
        UNPARSED("Unparsed Bytes"),
        // docs/protocol.md, sections 4 and 5
        FRAME_TYPE("Frame type (u8)"),
        FRAME_LENGTH("Payload length (u32 BE)"),
        MAGIC("Magic (4 B)"),
        NAME_LENGTH("Name length (u16 BE)"),
        NAME("Name (UTF-8)"),
        U8("u8"),
        U16("u16 BE"),
        U64("u64 BE"),
        I64("i64 BE, a time"),
        SHA256("SHA-256 (32 B)"),
        MORE_ENTRIES("Further entries, not divided");

        public final String typeLabel;

        SegmentKind(String typeLabel) {
            this.typeLabel = typeLabel;
        }
    }

    public record FrameSegment(
            String label,
            String fieldName,
            SegmentKind kind,
            int byteOffset,
            int byteLength,
            byte[] rawBytes,
            String hexValue,
            String decodedValue,
            String specificationNote
    ) {
        public boolean containsByteIndex(int index) {
            return index >= byteOffset && index < (byteOffset + byteLength);
        }

        public String byteRangeLabel() {
            if (byteLength <= 1) {
                return String.format("Byte [%d]", byteOffset);
            }
            return String.format("Bytes [%d..%d] (%dB)", byteOffset, byteOffset + byteLength - 1, byteLength);
        }
    }

    public String formattedTimestamp() {
        return TIME_FMT.format(timestamp);
    }

    public FrameSegment segmentForByte(int byteIndex) {
        for (FrameSegment seg : segments) {
            if (seg.containsByteIndex(byteIndex)) {
                return seg;
            }
        }
        return null;
    }

    public static String toHexBytes(byte[] bytes, int offset, int length, int maxBytes) {
        if (bytes == null || length <= 0) {
            return "";
        }
        int limit = Math.min(length, maxBytes);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < limit; i++) {
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format("%02X", bytes[offset + i] & 0xFF));
        }
        if (length > maxBytes) {
            sb.append(" …");
        }
        return sb.toString();
    }
}
