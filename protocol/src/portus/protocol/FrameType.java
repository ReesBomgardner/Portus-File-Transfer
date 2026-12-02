package portus.protocol;

/** The frame types (docs/protocol.md, section 4) and which side may send each. */
public enum FrameType {
    HELLO(0x10, Sender.CLIENT),
    HELLO_OK(0x11, Sender.SERVER),
    ERROR(0x12, Sender.SERVER),
    PING(0x13, Sender.CLIENT),
    PONG(0x14, Sender.SERVER),
    OK(0x15, Sender.SERVER),
    LIST_SHARES(0x20, Sender.CLIENT),
    SHARES(0x21, Sender.SERVER),
    LIST(0x22, Sender.CLIENT),
    LIST_PAGE(0x23, Sender.SERVER),
    DELETE(0x24, Sender.CLIENT),
    RENAME(0x25, Sender.CLIENT),
    MKDIR(0x26, Sender.CLIENT),
    DOWNLOAD(0x30, Sender.CLIENT),
    DOWNLOAD_OK(0x31, Sender.SERVER),
    UPLOAD(0x32, Sender.CLIENT),
    UPLOAD_OK(0x33, Sender.SERVER),
    DATA(0x34, Sender.EITHER),
    END(0x35, Sender.EITHER);

    public enum Sender { CLIENT, SERVER, EITHER }

    public final int code;
    public final Sender sender;

    FrameType(int code, Sender sender) {
        this.code = code;
        this.sender = sender;
    }

    /** The type with this code, or null if this version defines none. */
    public static FrameType lookup(int code) {
        for (FrameType type : values()) {
            if (type.code == code) return type;
        }
        return null;
    }

    public boolean sentByClient() {
        return sender != Sender.SERVER;
    }

    public boolean sentByServer() {
        return sender != Sender.CLIENT;
    }
}
