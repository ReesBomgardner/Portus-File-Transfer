package portus.protocol;

/** The error codes of the protocol (docs/protocol.md, section 8). */
public enum ErrorCode {
    MALFORMED_FRAME(0x0001, true),
    FRAME_TOO_LARGE(0x0002, true),
    UNEXPECTED_FRAME(0x0003, true),
    UNSUPPORTED_VERSION(0x0004, true),
    TOO_MANY_CONNECTIONS(0x0005, true),
    TIMEOUT(0x0006, true),
    INTERNAL_ERROR(0x0007, true),
    ACCESS_REVOKED(0x0008, true),
    ACCESS_DENIED(0x0100, false),
    READ_ONLY(0x0101, false),
    NOT_FOUND(0x0102, false),
    INVALID_NAME(0x0103, false),
    ALREADY_EXISTS(0x0104, false),
    NAME_UNAVAILABLE(0x0105, false),
    BUSY(0x0106, false),
    FILE_TOO_LARGE(0x0107, false),
    QUOTA_EXCEEDED(0x0108, false),
    INVALID_OFFSET(0x0109, false),
    HASH_MISMATCH(0x010A, false),
    STORAGE_ERROR(0x010B, false),
    FOLDER_NOT_EMPTY(0x010C, false),
    INVALID_MOVE(0x010D, false);

    public final int code;
    /** True if this error always ends the connection. */
    public final boolean alwaysFatal;

    ErrorCode(int code, boolean alwaysFatal) {
        this.code = code;
        this.alwaysFatal = alwaysFatal;
    }

    /** The error with this code, or null: a peer may send codes this version doesn't know. */
    public static ErrorCode lookup(int code) {
        for (ErrorCode error : values()) {
            if (error.code == code) return error;
        }
        return null;
    }
}
