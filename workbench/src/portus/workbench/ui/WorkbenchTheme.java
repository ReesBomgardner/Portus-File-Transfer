package portus.workbench.ui;


import java.awt.*;
import java.util.function.IntSupplier;

/**
 * The workbench's design tokens: every colour it paints, named for its role, with a value for
 * the light and the dark theme. A token is looked up when it is painted, so changing the theme
 * or the accent needs only a repaint (IntelliJ's {@code JBColor} works the same way).
 *
 * <p>The accent is a preset or the user's own colour. Either way it must keep text readable on
 * it and on every surface (WCAG AA), which {@code ThemeContrastTest} checks: the presets are
 * tuned by hand, and a custom colour keeps its hue while its lightness is moved, separately for
 * each theme, until it passes the same checks ({@link #useCustom}).
 */
public final class WorkbenchTheme {

    public enum Mode {
        LIGHT("Light"), DARK("Dark");

        public final String label;

        Mode(String label) {
            this.label = label;
        }
    }

    /**
     * Each accent's solid colour (a selected row, with white text on it) and its colour as text
     * or a mark on the theme's surfaces, per theme.
     */
    public enum Accent {
        BLUE("Blue", 0x1F4AA8, 0x1C449B, 0x3866D1, 0x8FAAF2),
        GOLD("Gold", 0x8A6D1C, 0x765D17, 0x8C6F1E, 0xD9B44A),
        PURPLE("Purple", 0x6E1F55, 0x661C4F, 0x9E5189, 0xD99BC8),
        GRAPHITE("Graphite", 0x5C5750, 0x524E48, 0x6E6962, 0xC4BFB7),
        /** The user's colour, made legible for each theme by {@link WorkbenchTheme#useCustom}. */
        CUSTOM("Custom…", 0, 0, 0, 0);

        public final String label;
        final int lightSolid, lightText, darkSolid, darkText;

        Accent(String label, int lightSolid, int lightText, int darkSolid, int darkText) {
            this.label = label;
            this.lightSolid = lightSolid;
            this.lightText = lightText;
            this.darkSolid = darkSolid;
            this.darkText = darkText;
        }

        public int solid(Mode mode) {
            if (this == CUSTOM) return mode == Mode.LIGHT ? custom[0] : custom[2];
            return mode == Mode.LIGHT ? lightSolid : darkSolid;
        }

        public int text(Mode mode) {
            if (this == CUSTOM) return mode == Mode.LIGHT ? custom[1] : custom[3];
            return mode == Mode.LIGHT ? lightText : darkText;
        }
    }

    private static volatile Mode mode = Mode.DARK;
    private static volatile Accent accent = Accent.BLUE;
    /** The colour the user chose, and what it became: light solid, light text, dark solid, dark text. */
    private static volatile int customChosen = 0x0A84FF;
    private static volatile int[] custom = {
            Accent.BLUE.lightSolid, Accent.BLUE.lightText, Accent.BLUE.darkSolid, Accent.BLUE.darkText};

    /** The colour last given to {@link #useCustom}, as chosen. */
    public static int customChosen() {
        return customChosen;
    }

    /**
     * Makes {@code rgb} the custom accent. Its hue and saturation are kept; for each theme its
     * lightness is moved as little as needed for white text on it, accent text on every surface
     * and a selected row against the rows around it to pass WCAG AA, with a small margin.
     */
    public static void useCustom(int rgb) {
        rgb &= 0xFFFFFF;
        int lightSolid = nearest(rgb, c -> solidPasses(Mode.LIGHT, c));
        int darkSolid = nearest(rgb, c -> solidPasses(Mode.DARK, c));
        int lightText = nearest(rgb, c -> textPasses(Mode.LIGHT, c, lightSolid));
        int darkText = nearest(rgb, c -> textPasses(Mode.DARK, c, darkSolid));
        custom = new int[]{lightSolid, lightText, darkSolid, darkText};
        customChosen = rgb;
    }

    private static final double MARGIN = 0.1;

    private static boolean solidPasses(Mode m, int c) {
        return contrast(0xFFFFFF, c) >= 4.5 + MARGIN
                && contrast(c, BG_PANEL.in(m)) >= 3 + MARGIN
                && contrast(c, BG_ROW_ALT.in(m)) >= 3 + MARGIN
                && contrast(TEXT_PRIMARY.in(m), tint(m, c)) >= 4.5 + MARGIN;
    }

    private static boolean textPasses(Mode m, int c, int solid) {
        for (Token surface : new Token[]{BG_WINDOW, BG_TOOLBAR, BG_PANEL, BG_ELEVATED, BG_HOVER}) {
            if (contrast(c, surface.in(m)) < 4.5 + MARGIN) return false;
        }
        return contrast(c, tint(m, solid)) >= 4.5 + MARGIN;
    }

    /** The colour of the same hue and saturation, with the lightness nearest {@code rgb}'s, that passes; blue's if none does. */
    private static int nearest(int rgb, java.util.function.IntPredicate passes) {
        float[] hsl = hsl(rgb);
        int best = -1;
        double bestDistance = Double.MAX_VALUE;
        for (int step = 0; step <= 400; step++) {
            double l = step / 400.0;
            int candidate = fromHsl(hsl[0], hsl[1], l);
            if (passes.test(candidate) && Math.abs(l - hsl[2]) < bestDistance) {
                best = candidate;
                bestDistance = Math.abs(l - hsl[2]);
            }
        }
        return best >= 0 ? best : rgb;
    }

    private static float[] hsl(int rgb) {
        double r = ((rgb >> 16) & 0xFF) / 255.0, g = ((rgb >> 8) & 0xFF) / 255.0, b = (rgb & 0xFF) / 255.0;
        double max = Math.max(r, Math.max(g, b)), min = Math.min(r, Math.min(g, b)), l = (max + min) / 2, h = 0, s = 0;
        if (max != min) {
            double d = max - min;
            s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
            if (max == r) h = ((g - b) / d + (g < b ? 6 : 0)) / 6;
            else if (max == g) h = ((b - r) / d + 2) / 6;
            else h = ((r - g) / d + 4) / 6;
        }
        return new float[]{(float) h, (float) s, (float) l};
    }

    private static int fromHsl(double h, double s, double l) {
        double q = l < 0.5 ? l * (1 + s) : l + s - l * s, p = 2 * l - q;
        int r = (int) Math.round(255 * hue(p, q, h + 1.0 / 3)), g = (int) Math.round(255 * hue(p, q, h)),
                b = (int) Math.round(255 * hue(p, q, h - 1.0 / 3));
        return (r << 16) | (g << 8) | b;
    }

    private static double hue(double p, double q, double t) {
        if (t < 0) t += 1;
        if (t > 1) t -= 1;
        if (t < 1.0 / 6) return p + (q - p) * 6 * t;
        if (t < 1.0 / 2) return q;
        if (t < 2.0 / 3) return p + (q - p) * (2.0 / 3 - t) * 6;
        return p;
    }

    /** WCAG 2.2 contrast ratio of two opaque colours. */
    public static double contrast(int a, int b) {
        double la = luminance(a), lb = luminance(b);
        return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
    }

    private static double luminance(int rgb) {
        return 0.2126 * linear((rgb >> 16) & 0xFF) + 0.7152 * linear((rgb >> 8) & 0xFF) + 0.0722 * linear(rgb & 0xFF);
    }

    private static double linear(int value) {
        double c = value / 255.0;
        return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    }

    /** The quiet tint of an accent's solid colour, as BG_ACCENT_TINT paints it in that theme. */
    static int tint(Mode m, int solid) {
        return m == Mode.LIGHT ? mix(solid, 0xFFFFFF, 0.14) : mix(solid, 0x1C1B19, 0.30);
    }

    public static Mode mode() {
        return mode;
    }

    public static Accent accent() {
        return accent;
    }

    /** Changes what every token paints as. The caller repaints, and updates the look and feel. */
    public static void use(Mode newMode, Accent newAccent) {
        mode = newMode;
        accent = newAccent;
    }

    /** A colour whose value is looked up each time it is painted. */
    public static final class Token extends Color {
        private final String name;
        private final IntSupplier rgb;
        private final int light, dark;

        private Token(String name, IntSupplier rgb, int light, int dark) {
            super(0, true);
            this.name = name;
            this.rgb = rgb;
            this.light = light;
            this.dark = dark;
        }

        /** A fixed token's value in a theme, whichever theme is in use. */
        int in(Mode m) {
            if (light < 0) throw new IllegalStateException(name + " depends on the accent");
            return m == Mode.LIGHT ? light : dark;
        }

        @Override
        public int getRGB() {
            return rgb.getAsInt();
        }

        @Override
        public String toString() {
            return name + String.format("#%06X", getRGB() & 0xFFFFFF);
        }
    }

    private static Token token(String name, int light, int dark) {
        return new Token(name, () -> 0xFF000000 | (mode == Mode.LIGHT ? light : dark), light, dark);
    }

    private static Token token(String name, IntSupplier rgb) {
        return new Token(name, () -> 0xFF000000 | rgb.getAsInt(), -1, -1);
    }

    /** {@code top} over {@code bottom} at {@code amount} (0 to 1), as an opaque colour. */
    static int mix(int top, int bottom, double amount) {
        int r = (int) Math.round(((top >> 16) & 0xFF) * amount + ((bottom >> 16) & 0xFF) * (1 - amount));
        int g = (int) Math.round(((top >> 8) & 0xFF) * amount + ((bottom >> 8) & 0xFF) * (1 - amount));
        int b = (int) Math.round((top & 0xFF) * amount + (bottom & 0xFF) * (1 - amount));
        return (r << 16) | (g << 8) | b;
    }

    // Surfaces
    public static final Token BG_WINDOW = token("BG_WINDOW", 0xF6F5F1, 0x1F1E1C);
    public static final Token BG_TOOLBAR = token("BG_TOOLBAR", 0xEDEBE6, 0x272624);
    public static final Token BG_PANEL = token("BG_PANEL", 0xFFFFFF, 0x1C1B19);
    public static final Token BG_ROW_ALT = token("BG_ROW_ALT", 0xF8F7F3, 0x211F1D);
    public static final Token BG_ELEVATED = token("BG_ELEVATED", 0xFFFFFF, 0x262523);
    public static final Token BG_SUBTLE = token("BG_SUBTLE", 0xEEECE7, 0x2D2B29);
    public static final Token BG_HOVER = token("BG_HOVER", 0xE7E5DF, 0x33312E);
    public static final Token BG_HEX_SURFACE = token("BG_HEX_SURFACE", 0xFAF9F6, 0x171615);
    /** Selected rows: at least 3:1 against both row colours; text on it must be TEXT_ON_SELECTION. */
    public static final Token BG_SELECTION = token("BG_SELECTION", () -> accent.solid(mode));
    /** A quiet tint of the accent for toggled controls and a selected item (not a row selection). */
    public static final Token BG_ACCENT_TINT = token("BG_ACCENT_TINT", () -> tint(mode, accent.solid(mode)));
    /** The same for a failure. */
    public static final Token BG_DANGER_TINT = token("BG_DANGER_TINT",
            () -> mode == Mode.LIGHT ? mix(0xC4001A, 0xFFFFFF, 0.10) : mix(0xFF453A, 0x1C1B19, 0.14));

    // Hairlines
    public static final Token BORDER_SUBTLE = token("BORDER_SUBTLE", 0xE2DFD8, 0x32302D);
    public static final Token BORDER_STRONG = token("BORDER_STRONG", 0xCAC6BD, 0x44413D);
    public static final Token BORDER_ACCENT = token("BORDER_ACCENT", () -> accent.text(mode));

    // Text
    public static final Token TEXT_PRIMARY = token("TEXT_PRIMARY", 0x1F1D1A, 0xECEAE4);
    public static final Token TEXT_ON_SELECTION = token("TEXT_ON_SELECTION", 0xFFFFFF, 0xFFFFFF);
    public static final Token TEXT_SECONDARY = token("TEXT_SECONDARY", 0x5E5A53, 0xA19D95);
    /** At least 4.5:1 (WCAG AA) on every surface except the hover fill. */
    public static final Token TEXT_MUTED = token("TEXT_MUTED", 0x69655D, 0x96928A);
    /** Characters that are not there (the gaps in a hex row). Decoration only. */
    public static final Token TEXT_GHOST = token("TEXT_GHOST", 0xDAD7D0, 0x2D2B29);

    // The accent, and the two colours that mean something
    /** The accent as a mark: a progress bar, a focus ring. Seen at 3:1 on every surface. */
    public static final Token ACCENT = token("ACCENT", () -> accent.text(mode));
    public static final Token ACCENT_TEXT = token("ACCENT_TEXT", () -> accent.text(mode));
    public static final Token SUCCESS = token("SUCCESS", 0x248A3D, 0x30D158);
    public static final Token SUCCESS_TEXT = token("SUCCESS_TEXT", 0x1A7330, 0x30D158);
    public static final Token DANGER = token("DANGER", 0xD70015, 0xFF453A);
    public static final Token DANGER_TEXT = token("DANGER_TEXT", 0xC4001A, 0xFF6961);

    // macOS window controls, drawn only in exported screenshots, where there is no window
    public static final Color MAC_CLOSE = new Color(0xFF5F56);
    public static final Color MAC_MINIMIZE = new Color(0xFFBD2E);
    public static final Color MAC_ZOOM = new Color(0x27C93F);

    private static final String UI_FONT_FAMILY;
    private static final String MONO_FONT_FAMILY;

    static {
        GraphicsEnvironment ge = GraphicsEnvironment.getLocalGraphicsEnvironment();
        String[] families = ge.getAvailableFontFamilyNames();
        // macOS first, then Windows (without its names the UI falls back to Arial and the
        // monospace to Courier New), then Java's logical fonts.
        // Segoe UI, not Windows 11's Segoe UI Variable: how Java draws a variable font is unchecked.
        UI_FONT_FAMILY = pickFont(families, ".AppleSystemUIFont", "SF Pro Text", "Helvetica Neue", "Inter", "Segoe UI", "SansSerif");
        MONO_FONT_FAMILY = pickFont(families, "SF Mono", "JetBrains Mono", "Menlo", "Monaco", "Cascadia Mono", "Consolas", "Monospaced");
    }

    private WorkbenchTheme() {}

    private static String pickFont(String[] available, String... candidates) {
        for (String c : candidates) {
            for (String a : available) {
                if (a.equalsIgnoreCase(c)) {
                    return a;
                }
            }
        }
        return candidates[candidates.length - 1];
    }

    // Fonts keep their fractional sizes (new Font(...) only takes whole points, which merged
    // 9.5/10, 10.5/11 and so on into the same size).
    private static final Font UI_PLAIN = new Font(UI_FONT_FAMILY, Font.PLAIN, 12);
    private static final Font UI_BOLD = new Font(UI_FONT_FAMILY, Font.BOLD, 12);
    private static final Font MONO_PLAIN = new Font(MONO_FONT_FAMILY, Font.PLAIN, 12);
    private static final Font MONO_BOLD = new Font(MONO_FONT_FAMILY, Font.BOLD, 12);

    public static Font uiRegular(float size) {
        return UI_PLAIN.deriveFont(size);
    }

    public static Font uiBold(float size) {
        return UI_BOLD.deriveFont(size);
    }

    /**
     * {@code font}, or Java's logical font of the same style and size if {@code font} lacks a
     * character of {@code text}: a physical font such as Segoe UI has no fallback of its own, and
     * a missing glyph (a "▾", say) would be drawn as a box.
     */
    public static Font forText(Font font, String text) {
        if (text == null || font.canDisplayUpTo(text) == -1) return font;
        return new Font(Font.DIALOG, font.getStyle(), 1).deriveFont(font.getSize2D());
    }

    public static Font monoRegular(float size) {
        return MONO_PLAIN.deriveFont(size);
    }

    public static Font monoBold(float size) {
        return MONO_BOLD.deriveFont(size);
    }

    /**
     * Makes {@code component} show its text literally. Swing otherwise renders any text that
     * starts with {@code <html>} as markup, including images fetched from a URL, and file names
     * and addresses are text someone else chose. Must be applied before the text is set.
     */
    public static <T extends javax.swing.JComponent> T plainText(T component) {
        component.putClientProperty("html.disable", Boolean.TRUE);
        return component;
    }

    public static void enableRetinaHints(Graphics2D g2) {
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_FRACTIONALMETRICS, RenderingHints.VALUE_FRACTIONALMETRICS_ON);
        g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
    }

    public static Color withAlpha(Color c, int alpha) {
        return new Color(c.getRed(), c.getGreen(), c.getBlue(), Math.max(0, Math.min(255, alpha)));
    }

    // The application icon: Trajan's hexagonal harbor at Portus, a stone quay around water, and
    // a file going out and one coming back. Fixed colours: the icon does not follow the theme.
    private static final Color ICON_BASALT_TOP = new Color(0x2E2C29), ICON_BASALT_BOTTOM = new Color(0x171615);
    private static final Color ICON_STONE = new Color(0x8A847B);
    private static final Color ICON_WATER_TOP = new Color(0x2A56B8), ICON_WATER_BOTTOM = new Color(0x163A8A);
    private static final Color ICON_ARROW = new Color(0xF3EFE6);

    /** The application icon at 512 x 512, for the Dock, the window and the packages from 48 px up. */
    public static java.awt.image.BufferedImage createAppIconImage() {
        int s = 512, pad = 40, w = s - pad * 2;
        float arc = 104;
        java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(s, s, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        enableRetinaHints(g);

        g.setColor(new Color(0, 0, 0, 90)); // shadow
        g.fill(new java.awt.geom.RoundRectangle2D.Float(pad, pad + 8, w, w, arc, arc));
        g.setPaint(new GradientPaint(0, pad, ICON_BASALT_TOP, 0, pad + w, ICON_BASALT_BOTTOM));
        g.fill(new java.awt.geom.RoundRectangle2D.Float(pad, pad, w, w, arc, arc));
        g.setColor(new Color(255, 255, 255, 36)); // rim
        g.setStroke(new BasicStroke(3f));
        g.draw(new java.awt.geom.RoundRectangle2D.Float(pad + 1.5f, pad + 1.5f, w - 3, w - 3, arc, arc));

        java.awt.geom.Path2D basin = hexagon(256, 256, 160);
        g.setPaint(new GradientPaint(0, 110, ICON_WATER_TOP, 0, 400, ICON_WATER_BOTTOM));
        g.fill(basin);
        g.setColor(ICON_STONE);
        g.setStroke(new BasicStroke(20f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(basin);
        // the quay lit from above: light on its upper edges, shade under its lower ones
        Shape clip = g.getClip();
        g.setStroke(new BasicStroke(5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.clip(new java.awt.geom.Rectangle2D.Float(0, 0, s, 256));
        g.setColor(new Color(255, 255, 255, 55));
        g.draw(hexagon(256, 256, 167));
        g.setClip(clip);
        g.clip(new java.awt.geom.Rectangle2D.Float(0, 256, s, 256));
        g.setColor(new Color(0, 0, 0, 70));
        g.draw(hexagon(256, 256, 153));
        g.setClip(clip);

        g.setColor(ICON_ARROW);
        harpoon(g, 168, 344, 224, +1, 20f, 52);
        harpoon(g, 168, 344, 288, -1, 20f, 52);
        g.dispose();
        return img;
    }

    /**
     * The icon drawn for 16 and 32 pixels, where the large one scaled down blurs: no shadow or
     * light, the tile to the edges, thicker lines.
     */
    public static java.awt.image.BufferedImage createSmallAppIconImage() {
        int s = 128;
        java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(s, s, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        enableRetinaHints(g);
        g.setColor(ICON_BASALT_BOTTOM);
        g.fill(new java.awt.geom.RoundRectangle2D.Float(0, 0, s, s, 30, 30));
        java.awt.geom.Path2D basin = hexagon(64, 64, 54);
        g.setColor(ICON_WATER_BOTTOM);
        g.fill(basin);
        g.setColor(ICON_STONE);
        g.setStroke(new BasicStroke(9f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(basin);
        g.setColor(ICON_ARROW);
        harpoon(g, 36, 92, 50, +1, 11f, 20);
        harpoon(g, 36, 92, 78, -1, 11f, 20);
        g.dispose();
        return img;
    }

    /** The icon at each size a window or taskbar may ask for, from the small drawing up to 32 px. */
    public static java.util.List<java.awt.Image> appIconImages() {
        java.awt.image.BufferedImage large = createAppIconImage(), small = createSmallAppIconImage();
        java.util.List<java.awt.Image> images = new java.util.ArrayList<>();
        for (int size : new int[]{16, 20, 24, 32, 48, 64, 128, 256, 512}) {
            images.add(scaledIcon(size <= 32 ? small : large, size));
        }
        return images;
    }

    /** {@code source} at {@code size}, halving first: smoother than one large step. */
    public static java.awt.image.BufferedImage scaledIcon(java.awt.image.BufferedImage source, int size) {
        java.awt.image.BufferedImage current = source;
        while (current.getWidth() / 2 >= size) current = drawScaled(current, current.getWidth() / 2);
        return current.getWidth() == size ? current : drawScaled(current, size);
    }

    private static java.awt.image.BufferedImage drawScaled(java.awt.image.BufferedImage source, int size) {
        java.awt.image.BufferedImage target = new java.awt.image.BufferedImage(size, size, java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = target.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC);
        g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
        g.drawImage(source, 0, 0, size, size, null);
        g.dispose();
        return target;
    }

    /** A hexagon with flat top and bottom, as the harbor's basin is drawn. */
    private static java.awt.geom.Path2D hexagon(double cx, double cy, double r) {
        java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
        for (int i = 0; i < 6; i++) {
            double a = Math.toRadians(60 * i);
            if (i == 0) p.moveTo(cx + r * Math.cos(a), cy + r * Math.sin(a));
            else p.lineTo(cx + r * Math.cos(a), cy + r * Math.sin(a));
        }
        p.closePath();
        return p;
    }

    /** An arrow with one barb, like the halves of ⇌: right with the barb up (+1), left with it down (-1). */
    private static void harpoon(Graphics2D g, double x0, double x1, double y, int dir, float width, double head) {
        double tail = dir > 0 ? x0 : x1, tip = dir > 0 ? x1 : x0;
        java.awt.geom.Path2D p = new java.awt.geom.Path2D.Double();
        p.moveTo(tail, y);
        p.lineTo(tip, y);
        p.lineTo(tip - dir * head * Math.cos(0.75), y - dir * head * Math.sin(0.75));
        g.setStroke(new BasicStroke(width, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g.draw(p);
    }
}
