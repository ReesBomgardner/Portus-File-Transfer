package portus.workbench.ui;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntConsumer;

/**
 * Where a pane is looking, as Finder's path bar shows it: each part of the path is a link to
 * that folder, separated by "›", which is only a mark and does nothing when clicked. When the parts don't fit, the ones in the middle fold into
 * "…", which lists them; the first and the last stay, and the last is shortened if it must be.
 * Names are drawn as plain text, never as HTML.
 */
public final class Breadcrumbs extends JComponent {
    private static final int GAP = 6;
    /** The width the last part is given before the first part folds away too. */
    private static final int LAST_AT_LEAST = 120;
    private final List<JButton> crumbs = new ArrayList<>();
    private final List<JLabel> separators = new ArrayList<>();
    private final JButton fold = link("…");
    private final JPopupMenu folded = new JPopupMenu();
    private List<String> labels = List.of();
    private IntConsumer onClick = i -> { };
    private boolean firstJoins;

    public Breadcrumbs() {
        setLayout(null);
        setOpaque(false);
        fold.setToolTipText("Folders in between");
        fold.addActionListener(e -> folded.show(fold, 0, fold.getHeight() + 4));
        add(fold);
    }

    /**
     * Shows {@code parts}; a click on part {@code i} calls {@code onClick} with {@code i}. The
     * last part is where the pane is, and is drawn stronger. With {@code firstJoins} no "›" is
     * drawn after the first part.
     */
    public void setParts(List<String> parts, boolean firstJoins, IntConsumer onClick) {
        if (parts.equals(labels) && this.firstJoins == firstJoins) {
            this.onClick = onClick;
            return;
        }
        this.labels = List.copyOf(parts);
        this.firstJoins = firstJoins;
        this.onClick = onClick;
        for (JButton b : crumbs) remove(b);
        for (JLabel l : separators) remove(l);
        crumbs.clear();
        separators.clear();
        for (int i = 0; i < parts.size(); i++) {
            int index = i;
            JButton crumb = link(parts.get(i));
            crumb.setForeground(i == parts.size() - 1 ? WorkbenchTheme.TEXT_PRIMARY : WorkbenchTheme.TEXT_SECONDARY);
            crumb.addActionListener(e -> this.onClick.accept(index));
            crumb.getAccessibleContext().setAccessibleName(parts.get(i));
            crumbs.add(crumb);
            add(crumb);
            if (i < parts.size() - 1) {
                JLabel separator = WorkbenchTheme.plainText(new JLabel(i == 0 && firstJoins ? "" : "›"));
                separator.setFont(WorkbenchTheme.uiRegular(12f));
                separator.setForeground(WorkbenchTheme.TEXT_MUTED);
                separators.add(separator);
                add(separator);
            }
        }
        revalidate();
        repaint();
    }

    private static JButton link(String text) {
        JButton b = WorkbenchTheme.plainText(new JButton(text));
        b.setFont(WorkbenchTheme.forText(WorkbenchTheme.uiRegular(12f), text));
        b.setContentAreaFilled(false);
        b.setBorderPainted(false);
        b.setFocusPainted(false);
        b.setOpaque(false);
        b.setMargin(new Insets(0, 0, 0, 0));
        b.setBorder(BorderFactory.createEmptyBorder());
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    private int width(Component c) {
        return c.getPreferredSize().width;
    }

    /**
     * A part's full width, from its name rather than from the button, whose text may be the
     * shortened one: the preferred size never depends on the layout it decides.
     */
    private int crumbWidth(int i) {
        JButton b = crumbs.get(i);
        return b.getFontMetrics(b.getFont()).stringWidth(labels.get(i)) + 2;
    }

    /** A separator and its gaps; none where {@code firstJoins} leaves it out. */
    private int separatorWidth(int i) {
        JLabel l = separators.get(i);
        return l.getText().isEmpty() ? 0 : GAP + width(l) + GAP;
    }

    private int fullWidth() {
        int w = 0;
        for (int i = 0; i < crumbs.size(); i++) {
            w += crumbWidth(i);
            if (i < separators.size()) w += separatorWidth(i);
        }
        return w;
    }

    @Override
    public Dimension getPreferredSize() {
        return new Dimension(fullWidth(), 21);
    }

    @Override
    public Dimension getMinimumSize() {
        return new Dimension(Math.min(fullWidth(), 80), 21);
    }

    @Override
    public Dimension getMaximumSize() {
        return getPreferredSize();
    }

    @Override
    public void doLayout() {
        int available = getWidth(), h = getHeight();
        int n = crumbs.size();
        // Fold parts 1, 2, … in turn until the rest fits; the first and the last always show.
        int hidden = 0;
        while (n > 2 && hidden < n - 2 && widthWith(hidden) > available) hidden++;
        // Still too narrow to show much of the last part: the first folds too.
        boolean foldFirst = n >= 2 && widthWith(hidden) > available
                && widthWith(hidden) - crumbWidth(n - 1) + Math.min(crumbWidth(n - 1), LAST_AT_LEAST) > available;
        folded.removeAll();
        for (int i = foldFirst ? 0 : 1; i <= hidden; i++) {
            int index = i;
            JMenuItem item = WorkbenchTheme.plainText(new JMenuItem(labels.get(i)));
            item.addActionListener(e -> onClick.accept(index));
            folded.add(item);
        }
        // What shows, in order: crumb 0, then (if folded) its separator and "…", then from the
        // separator before the first part still shown, everything to the end.
        List<Component> shown = new ArrayList<>();
        for (Component c : getComponents()) c.setVisible(false);
        if (foldFirst) {
            shown.add(fold);
        } else {
            if (n > 0) shown.add(crumbs.get(0));
            if (hidden > 0) {
                shown.add(separators.get(0));
                shown.add(fold);
            }
        }
        for (int i = hidden + 1; i < n; i++) {
            shown.add(separators.get(i - 1));
            shown.add(crumbs.get(i));
        }
        int x = 0;
        for (Component c : shown) {
            c.setVisible(true);
            Dimension d = c.getPreferredSize();
            int index = c instanceof JButton b ? crumbs.indexOf(b) : -1;
            boolean isSeparator = c instanceof JLabel l && !l.getText().isEmpty();
            int w = index >= 0 ? crumbWidth(index) : d.width;
            if (index >= 0) {
                // Only the last part is ever too wide by now: it is shortened in the middle.
                JButton crumb = (JButton) c;
                String text = labels.get(index);
                if (index == n - 1 && w > available - x) {
                    w = Math.max(24, available - x);
                    text = middle(text, crumb.getFontMetrics(crumb.getFont()), w - 2);
                }
                if (!text.equals(crumb.getText())) crumb.setText(text);
                crumb.setToolTipText(text.equals(labels.get(index)) ? null : labels.get(index));
            }
            if (isSeparator) x += GAP;
            c.setBounds(x, (h - d.height) / 2, w, d.height);
            x += w + (isSeparator ? GAP : 0);
        }
    }

    /** The button of part {@code i}: for a menu shown under it. */
    public JComponent part(int i) {
        return crumbs.get(i);
    }

    /** {@code text}, shortened in the middle with "…" until it fits {@code width}. */
    public static String middle(String text, FontMetrics fm, int width) {
        if (fm.stringWidth(text) <= width) return text;
        int keep = text.length() - 1;
        while (keep > 2) {
            int head = (keep + 1) / 2, tail = keep - head;
            String shown = text.substring(0, head) + "…" + text.substring(text.length() - tail);
            if (fm.stringWidth(shown) <= width) return shown;
            keep--;
        }
        return "…";
    }

    /** The width with parts 1 to {@code hidden} folded into "…". */
    private int widthWith(int hidden) {
        if (hidden == 0) return fullWidth();
        int w = crumbWidth(0) + separatorWidth(0) + width(fold) + separatorWidth(hidden);
        for (int i = hidden + 1; i < crumbs.size(); i++) {
            w += crumbWidth(i);
            if (i < separators.size()) w += separatorWidth(i);
        }
        return w;
    }
}
