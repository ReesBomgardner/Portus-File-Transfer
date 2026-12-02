package portus.protocol;

/**
 * Makes text from the other side of a connection safe to write to a terminal or a log.
 *
 * <p>A file name is chosen by whoever uploaded it, or by the server that lists it. Written raw,
 * a line break in one forges a log entry, and an escape sequence drives the reader's terminal:
 * it can clear the screen, recolor output or rewrite lines already shown. A bidirectional
 * override (U+202E) makes a name ending {@code fdp.exe} display as ending {@code exe.pdf}.
 */
public final class SafeText {

    private SafeText() {
    }

    /**
     * {@code text} with every character that could break out of its line or act on a terminal
     * replaced by a visible escape ({@code \n}, {@code \r}, {@code \t}, otherwise
     * a backslash, {@code u} and four hex digits). A backslash is doubled, so two different inputs never produce the
     * same output and an escape can't be faked by typing one.
     */
    public static String escape(String text) {
        return escape(text, true);
    }

    /**
     * Like {@link #escape} but leaves backslashes alone: for a whole line that may already
     * contain escaped parts. Guarantees only that the result is a single inert line.
     */
    public static String oneLine(String text) {
        return escape(text, false);
    }

    private static boolean isControlOrLineBreak(int codePoint) {
        int type = Character.getType(codePoint);
        return type == Character.CONTROL || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR;
    }

    /** The characters that reorder how the text around them is displayed. */
    private static boolean isBidiControl(int c) {
        return c == 0x061C || c == 0x200E || c == 0x200F || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069);
    }

    private static String escape(String text, boolean doubleBackslash) {
        StringBuilder out = null; // allocated on the first character that needs escaping
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            String replacement;
            if (c == '\\' && doubleBackslash) replacement = "\\\\";
            else if (c == '\n') replacement = "\\n";
            else if (c == '\r') replacement = "\\r";
            else if (c == '\t') replacement = "\\t";
            else if (isControlOrLineBreak(c) || isBidiControl(c) || isUnpairedSurrogate(text, i)) {
                replacement = String.format("\\u%04x", (int) c);
            } else replacement = null;

            if (replacement != null && out == null) out = new StringBuilder(text.length() + 16).append(text, 0, i);
            if (out != null) {
                if (replacement != null) out.append(replacement);
                else out.append(c);
            }
        }
        return out == null ? text : out.toString();
    }

    private static boolean isUnpairedSurrogate(String text, int i) {
        char c = text.charAt(i);
        if (Character.isHighSurrogate(c)) return i + 1 >= text.length() || !Character.isLowSurrogate(text.charAt(i + 1));
        if (Character.isLowSurrogate(c)) return i == 0 || !Character.isHighSurrogate(text.charAt(i - 1));
        return false;
    }
}
