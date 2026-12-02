package portus;

import portus.workbench.ui.WorkbenchTheme;
import portus.workbench.ui.WorkbenchTheme.Accent;
import portus.workbench.ui.WorkbenchTheme.Mode;
import portus.workbench.ui.WorkbenchTheme.Token;

import java.util.ArrayList;
import java.util.List;

import static portus.workbench.ui.WorkbenchTheme.*;

/**
 * Every theme and accent the workbench offers keeps its text readable: WCAG 2.2 contrast
 * ratios, 4.5:1 for text (1.4.3) and 3:1 for the parts of a control that must be seen
 * (1.4.11), computed from the tokens themselves for each combination. The presets are checked
 * one by one; a custom accent is checked for a spread of colours (the primaries, black, white,
 * greys and 500 seeded random ones), in both themes. Needs no display.
 */
public final class ThemeContrastTest {
    private static int passed, failed;

    /** Surfaces text is drawn on. The hover fill is checked apart: muted text is exempt there. */
    private static final List<Token> SURFACES = List.of(BG_WINDOW, BG_TOOLBAR, BG_PANEL, BG_ROW_ALT, BG_ELEVATED, BG_SUBTLE, BG_HEX_SURFACE);

    public static void main(String[] args) {
        System.setProperty("java.awt.headless", "true");
        for (Mode mode : Mode.values()) {
            for (Accent accent : Accent.values()) {
                if (accent == Accent.CUSTOM) continue;
                WorkbenchTheme.use(mode, accent);
                report(mode.label + ", " + accent.label, check());
            }
        }

        java.util.List<Integer> colours = new ArrayList<>(List.of(0xFF0000, 0x00FF00, 0x0000FF, 0xFFFF00, 0x00FFFF,
                0xFF00FF, 0x000000, 0xFFFFFF, 0x808080, 0x1B1B1C, 0xF5F5F7, 0xFF453A, 0x30D158));
        java.util.Random random = new java.util.Random(1);
        for (int i = 0; i < 500; i++) colours.add(random.nextInt(0x1000000));
        List<String> problems = new ArrayList<>();
        for (int colour : colours) {
            WorkbenchTheme.useCustom(colour);
            for (Mode mode : Mode.values()) {
                WorkbenchTheme.use(mode, Accent.CUSTOM);
                for (String problem : check()) problems.add(String.format("#%06X, %s: %s", colour, mode.label, problem));
            }
        }
        report("Custom accent, " + colours.size() + " colours, both themes", problems);
        report("Application icon: every size, transparent corners, the water in the middle", iconProblems());
        WorkbenchTheme.use(Mode.DARK, Accent.BLUE);
        System.out.printf("%n%d passed, %d failed, 0 skipped%n", passed, failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    /** The checks, for the theme and accent in use. */
    private static List<String> check() {
        List<String> problems = new ArrayList<>();
        for (Token surface : SURFACES) {
            need(problems, TEXT_PRIMARY, surface, 4.5);
            need(problems, TEXT_SECONDARY, surface, 4.5);
            need(problems, TEXT_MUTED, surface, 4.5);
        }
        for (Token text : List.of(TEXT_PRIMARY, TEXT_SECONDARY)) need(problems, text, BG_HOVER, 4.5);

        // Status and accent text, where the workbench draws it.
        for (Token surface : List.of(BG_WINDOW, BG_TOOLBAR, BG_PANEL, BG_ELEVATED, BG_HOVER)) {
            need(problems, ACCENT_TEXT, surface, 4.5);
            need(problems, SUCCESS_TEXT, surface, 4.5);
            need(problems, DANGER_TEXT, surface, 4.5);
        }
        // A selected inspector item: its accent text on the tint.
        need(problems, ACCENT_TEXT, BG_ACCENT_TINT, 4.5);
        need(problems, DANGER_TEXT, BG_DANGER_TINT, 4.5);
        need(problems, TEXT_PRIMARY, BG_ACCENT_TINT, 4.5);

        // A selected row: its text, and the row against the rows around it.
        need(problems, TEXT_ON_SELECTION, BG_SELECTION, 4.5);
        need(problems, BG_SELECTION, BG_PANEL, 3.0);
        need(problems, BG_SELECTION, BG_ROW_ALT, 3.0);

        // Status dots, the progress bar and focus rings must be seen.
        for (Token surface : List.of(BG_TOOLBAR, BG_PANEL)) {
            need(problems, SUCCESS, surface, 3.0);
            need(problems, DANGER, surface, 3.0);
            need(problems, ACCENT, surface, 3.0);
            need(problems, BORDER_ACCENT, surface, 3.0);
        }
        return problems;
    }

    /** The icon the window, the Dock and the packages use: what would show if a size were missing or blank. */
    private static List<String> iconProblems() {
        List<String> problems = new ArrayList<>();
        List<java.awt.Image> images = WorkbenchTheme.appIconImages();
        int[] sizes = {16, 20, 24, 32, 48, 64, 128, 256, 512};
        if (images.size() != sizes.length) problems.add(images.size() + " sizes");
        for (int i = 0; i < Math.min(sizes.length, images.size()); i++) {
            java.awt.image.BufferedImage image = (java.awt.image.BufferedImage) images.get(i);
            int size = sizes[i];
            if (image.getWidth() != size || image.getHeight() != size) problems.add(size + " px is " + image.getWidth() + " px");
            // the large drawing has a margin; the small one runs to the edge with rounded corners
            if ((image.getRGB(0, 0) >>> 24) > (size >= 48 ? 16 : 200)) problems.add(size + " px: the corner is not transparent");
            int middle = image.getRGB(size / 2, size / 2 + Math.max(1, size / 16)) & 0xFFFFFF;
            int r = middle >> 16, g = (middle >> 8) & 0xFF, b = middle & 0xFF;
            boolean water = b > r + 40 && b > g + 20, arrow = r > 200 && g > 200 && b > 190;
            if (!water && !arrow) problems.add(String.format("%d px: the middle is #%06X, not water or an arrow", size, middle));
        }
        return problems;
    }

    private static void report(String name, List<String> problems) {
        if (problems.isEmpty()) {
            passed++;
            System.out.printf("  %-52s pass%n", name);
        } else {
            failed++;
            System.out.printf("  %-52s FAIL (%d)%n", name, problems.size());
            for (String problem : problems.subList(0, Math.min(10, problems.size()))) System.out.println("        " + Printable.of(problem));
        }
    }

    private static void need(List<String> problems, Token front, Token back, double minimum) {
        double ratio = contrast(front.getRGB(), back.getRGB());
        if (ratio < minimum) {
            problems.add(String.format("%s on %s: %.2f:1, needs %.1f:1", front, back, ratio, minimum));
        }
    }

    /** WCAG 2.2 contrast ratio of two opaque sRGB colours. */
    static double contrast(int a, int b) {
        double la = luminance(a), lb = luminance(b);
        return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    }

    private static double luminance(int rgb) {
        return 0.2126 * channel((rgb >> 16) & 0xFF) + 0.7152 * channel((rgb >> 8) & 0xFF) + 0.0722 * channel(rgb & 0xFF);
    }

    private static double channel(int value) {
        double c = value / 255.0;
        return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    }
}
