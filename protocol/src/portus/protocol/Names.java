package portus.protocol;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;

/** File and share names (docs/protocol.md, section 5.1). */
public final class Names {
    /** The longest name field the wire format allows, whatever a server announces. */
    public static final int MAX_WIRE_BYTES = 1_024;
    public static final int MAX_SHARE_NAME_BYTES = 64;

    private Names() {
    }

    /** Strict UTF-8 (rule 1): bad sequences are an error, never repaired. Null if not UTF-8. */
    public static String decode(byte[] raw) {
        try {
            CharBuffer chars = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw));
            return chars.toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    public static byte[] encode(String name) {
        return name.getBytes(StandardCharsets.UTF_8);
    }

    public static String normalize(String name) {
        return Normalizer.normalize(name, Normalizer.Form.NFC);
    }

    /**
     * Why an already normalized name is not a valid file name (rules 4 to 7), or null if it is.
     * Rule 8, names the filesystem can't store faithfully, is the server's to add.
     */
    public static String whyInvalid(String normalized, int maxNameBytes) {
        if (normalized.isEmpty()) return "the name is empty";
        int bytes = encode(normalized).length;
        if (bytes > maxNameBytes) return "the name is " + bytes + " bytes; the limit is " + maxNameBytes;
        if (normalized.startsWith(".")) return "names beginning with \".\" are reserved";
        for (int i = 0; i < normalized.length(); ) {
            int c = normalized.codePointAt(i);
            i += Character.charCount(c);
            if (c == '/' || c == '\\') return "the name contains a path separator";
            int type = Character.getType(c);
            if (type == Character.CONTROL) return String.format("the name contains the control character U+%04X", c);
            if (type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR) {
                return String.format("the name contains the line break U+%04X", c);
            }
            if ((c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069)) {
                return String.format("the name contains the bidirectional control U+%04X", c);
            }
            if (c == 0x200B || c == 0x2060 || c == 0xFEFF) {
                return String.format("the name contains the invisible character U+%04X", c);
            }
        }
        return null;
    }

    /**
     * True where file names follow Windows' rules (specification 5.1, rule 8): always on
     * Windows, and elsewhere when the system property {@code portus.windowsNames} is
     * {@code true}, which lets tests on other systems check the rule. The property can only
     * turn the rule on: on Windows a name such as "a:b" would reach NTFS as an alternate data
     * stream, so no setting switches it off there.
     */
    public static boolean windowsRules() {
        if (System.getProperty("os.name", "").startsWith("Windows")) return true;
        return Boolean.getBoolean("portus.windowsNames");
    }

    private static final java.util.Set<String> WINDOWS_DEVICES = java.util.Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³",
            "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³");

    /**
     * Why Windows can't hold {@code name} as one ordinary file (rule 8), or null. A {@code :}
     * names an alternate data stream of another file, which a folder listing doesn't show and a
     * quota doesn't count; a device name such as {@code NUL} opens the device, with or without an
     * extension; a trailing dot or space is dropped, so {@code a.} and {@code a} are one file.
     */
    public static String whyNotOnWindows(String name) {
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if ("<>:\"|?*".indexOf(c) >= 0) return "a Windows file name can't contain \"" + c + "\"";
        }
        if (name.endsWith(".") || name.endsWith(" ")) return "a Windows file name can't end with a dot or a space";
        int dot = name.indexOf('.');
        String stem = (dot < 0 ? name : name.substring(0, dot)).stripTrailing().toUpperCase(java.util.Locale.ROOT);
        if (WINDOWS_DEVICES.contains(stem)) return "\"" + stem + "\" is a device name on Windows";
        return null;
    }

    /** {@link #whyInvalid}, and rule 8 where Windows' rules apply ({@link #windowsRules}). */
    public static String whyInvalidHere(String normalized, int maxNameBytes) {
        String why = whyInvalid(normalized, maxNameBytes);
        return why != null || !windowsRules() ? why : whyNotOnWindows(normalized);
    }

    // ------------------------------------------------------------------ paths (section 5.2)

    /** The longest path field the wire format allows (5.2, rule 2), and the most segments (rule 6). */
    public static final int MAX_PATH_WIRE_BYTES = 4_096;
    public static final int MAX_PATH_SEGMENTS = 32;

    /**
     * Why an already normalized path is not valid (5.2, rules 4 to 6), or null if it is. Each
     * segment is held to {@link #whyInvalid}; rule 7, a path the filesystem can't hold, and the
     * Windows rules are the server's to add ({@link #whyInvalidPathHere}).
     */
    public static String whyInvalidPath(String normalized, int maxNameBytes) {
        if (normalized.isEmpty()) return "the path is empty";
        int bytes = encode(normalized).length;
        if (bytes > MAX_PATH_WIRE_BYTES) return "the path is " + bytes + " bytes; the limit is " + MAX_PATH_WIRE_BYTES;
        String[] segments = normalized.split("/", -1);
        if (segments.length > MAX_PATH_SEGMENTS) {
            return "the path has " + segments.length + " parts; the limit is " + MAX_PATH_SEGMENTS;
        }
        for (String segment : segments) {
            if (segment.isEmpty()) return "the path has an empty part (a leading, trailing or doubled \"/\")";
            String why = whyInvalid(segment, maxNameBytes);
            if (why != null) return segments.length == 1 ? why : "\"" + segment + "\": " + why;
        }
        return null;
    }

    /** {@link #whyInvalidPath}, and the Windows rules for each segment where they apply. */
    public static String whyInvalidPathHere(String normalized, int maxNameBytes) {
        String why = whyInvalidPath(normalized, maxNameBytes);
        if (why != null || !windowsRules()) return why;
        for (String segment : normalized.split("/")) {
            String windows = whyNotOnWindows(segment);
            if (windows != null) return windows;
        }
        return null;
    }

    /** The segments of a valid path. */
    public static java.util.List<String> segments(String path) {
        return path.isEmpty() ? java.util.List.of() : java.util.List.of(path.split("/"));
    }

    /** The last segment of a path: the name of what it names. */
    public static String lastSegment(String path) {
        return path.substring(path.lastIndexOf('/') + 1);
    }

    /** The folder a path is in: "" for one directly in the share. */
    public static String parentPath(String path) {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? "" : path.substring(0, slash);
    }

    /** {@code folder} and {@code name} joined: a path. */
    public static String join(String folder, String name) {
        return folder.isEmpty() ? name : folder + "/" + name;
    }

    /** True if {@code path} is {@code folder} or inside it, segment by segment (5.2, rule 9). */
    public static boolean isWithin(String path, String folder) {
        return path.equals(folder) || path.startsWith(folder + "/");
    }

    /** Orders names as the specification does: by the bytes of their UTF-8 form, i.e. by code point. */
    public static int compare(String a, String b) {
        return java.util.Arrays.compareUnsigned(encode(a), encode(b));
    }
}
