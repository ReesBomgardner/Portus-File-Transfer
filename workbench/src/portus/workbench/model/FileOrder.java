package portus.workbench.model;

import portus.workbench.model.ProtocolEvent.FileEntry;

import java.text.Collator;
import java.util.Comparator;
import java.util.Locale;

/**
 * The order both panes list files in: folders first, then by the chosen column, ties broken by
 * name. Names compare as Finder and Explorer compare them: ignoring case, and with runs of digits
 * as numbers, so "Episode 2" comes before "Episode 10".
 */
public final class FileOrder {

    /** In the order the panes show them. */
    public enum Column { NAME, MODIFIED, KIND, SIZE }

    private FileOrder() {
    }

    public static Comparator<FileEntry> of(Column column, boolean ascending) {
        Comparator<FileEntry> byName = Comparator.comparing(FileEntry::name, FileOrder::compareNames);
        Comparator<FileEntry> chosen = switch (column) {
            case NAME -> byName;
            case KIND -> Comparator.comparing((FileEntry e) -> e.formatBadge() == null ? "" : e.formatBadge().toLowerCase(Locale.ROOT))
                    .thenComparing(byName);
            case SIZE -> Comparator.comparingLong(FileEntry::sizeBytes).thenComparing(byName);
            case MODIFIED -> Comparator.comparingLong(FileEntry::lastModifiedEpochMs).thenComparing(byName);
        };
        if (!ascending) chosen = chosen.reversed();
        // Folders stay on top whichever way the rest is sorted.
        return Comparator.comparing((FileEntry e) -> !e.isFolder()).thenComparing(chosen);
    }

    /**
     * Case-insensitive, digit runs as numbers. Compared in levels across the whole name, as a
     * dictionary does: first the letters and numbers alone, then accents, then case. So
     * "Épisode 3" sorts between "episode 2" and "Episode 10".
     */
    public static int compareNames(String a, String b) {
        for (int strength : new int[] {Collator.PRIMARY, Collator.SECONDARY, Collator.TERTIARY}) {
            int c = compareAt(a, b, strength);
            if (c != 0) return c;
        }
        return a.compareTo(b); // never equal for different names: a stable, total order
    }

    private static int compareAt(String a, String b, int strength) {
        Collator collator = Collator.getInstance(Locale.ROOT);
        collator.setStrength(strength);
        int i = 0, j = 0;
        while (i < a.length() && j < b.length()) {
            boolean da = Character.isDigit(a.charAt(i)), db = Character.isDigit(b.charAt(j));
            int ei = run(a, i, da), ej = run(b, j, db);
            int c = da && db ? compareNumbers(a.substring(i, ei), b.substring(j, ej), strength)
                    : collator.compare(a.substring(i, ei), b.substring(j, ej));
            if (c != 0) return c;
            i = ei;
            j = ej;
        }
        return Integer.compare(a.length() - i, b.length() - j);
    }

    private static int run(String s, int from, boolean digits) {
        int k = from;
        while (k < s.length() && Character.isDigit(s.charAt(k)) == digits) k++;
        return k;
    }

    /** By value; at the finest level, more leading zeros after fewer ("7" before "007"). */
    private static int compareNumbers(String a, String b, int strength) {
        String x = a.replaceFirst("^0+(?=.)", ""), y = b.replaceFirst("^0+(?=.)", "");
        if (x.length() != y.length()) return Integer.compare(x.length(), y.length());
        int c = x.compareTo(y);
        if (c != 0) return c;
        return strength == Collator.TERTIARY ? Integer.compare(a.length(), b.length()) : 0;
    }
}
