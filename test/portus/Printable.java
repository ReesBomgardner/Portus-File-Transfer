package portus;

/**
 * Test output made safe for a terminal. A failure's text can carry a file name from the test,
 * and one with an escape sequence can clear the Windows console and wipe earlier results off
 * the screen. Control characters are written as {@code \\uXXXX}.
 */
final class Printable {
    private Printable() {
    }

    static String of(Object text) {
        String s = String.valueOf(text);
        StringBuilder out = new StringBuilder(s.length());
        s.codePoints().forEach(c -> {
            if (Character.isISOControl(c) || c == 0x2028 || c == 0x2029) out.append(String.format("\\u%04x", c));
            else out.appendCodePoint(c);
        });
        return out.toString();
    }
}
