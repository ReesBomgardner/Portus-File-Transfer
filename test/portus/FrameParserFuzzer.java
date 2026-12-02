package portus;

/**
 * Fuzz target for the frame parser, in the form Jazzer and libFuzzer expect:
 * {@code make fuzz JAZZER=/path/to/jazzer}. The first byte picks what the rest is: a frame from
 * a client, a frame from a server, or a file name.
 *
 * <p>The property: every input gets a verdict. The parser may refuse anything, but only by
 * returning; an exception of any kind (an index out of bounds, a negative array size, a number
 * format error) is a finding, as is running out of memory, since no frame may cause an
 * allocation above the 64 KiB payload limit.
 */
public final class FrameParserFuzzer {
    public static void fuzzerTestOneInput(byte[] data) {
        if (data.length == 0) return;
        byte[] rest = java.util.Arrays.copyOfRange(data, 1, data.length);
        String verdict = switch (data[0] & 3) {
            case 0 -> FrameDescribe.describe(true, rest);
            case 1 -> FrameDescribe.describe(false, rest);
            default -> FrameDescribe.describeName(rest);
        };
        if (verdict == null || verdict.isEmpty()) throw new AssertionError("no verdict");
    }
}
