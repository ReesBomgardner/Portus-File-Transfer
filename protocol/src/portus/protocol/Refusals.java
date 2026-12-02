package portus.protocol;

/** What each request error means, in words for a person. One wording for every client. */
public final class Refusals {
    private Refusals() {
    }

    /** The reason, as the end of a sentence: "Refused: " + reason. */
    public static String reason(ErrorCode error) {
        return switch (error) {
            case ACCESS_DENIED -> "there is no such share, or this key may not use it";
            case READ_ONLY -> "this key may only read that share";
            case NOT_FOUND -> "there is no such file or folder, or the folder it would go in doesn't exist";
            case INVALID_NAME -> "the server does not accept that name";
            case ALREADY_EXISTS -> "something with that name exists";
            case NAME_UNAVAILABLE -> "that name is taken by a folder, or by something the server doesn't show";
            case BUSY -> "another upload to that name is in progress";
            case FILE_TOO_LARGE -> "the file is larger than the server accepts";
            case QUOTA_EXCEEDED -> "the share has no room for it";
            case INVALID_OFFSET -> "the server's file is shorter than the part already held";
            case HASH_MISMATCH -> "the server computed a different SHA-256 for what it received; nothing was stored";
            case STORAGE_ERROR -> "the server could not read or store the file; if it is open in a program on the server, try again once it is closed";
            case FOLDER_NOT_EMPTY -> "the folder isn't empty";
            case INVALID_MOVE -> "a folder can't be moved into itself";
            case TOO_MANY_CONNECTIONS -> "this key has too many connections open";
            case ACCESS_REVOKED -> "this key's access was withdrawn";
            case TIMEOUT -> "the server gave up waiting";
            default -> "the server reported " + error.name();
        };
    }
}
