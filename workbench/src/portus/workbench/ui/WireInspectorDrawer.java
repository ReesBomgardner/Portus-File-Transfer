package portus.workbench.ui;

import portus.workbench.model.DissectedFrame;
import portus.workbench.model.DissectedFrame.Direction;
import portus.workbench.model.DissectedFrame.FrameSegment;
import portus.workbench.model.DissectedFrame.SegmentKind;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableColumnModel;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;
import java.util.ArrayList;
import java.util.List;
import java.util.prefs.Preferences;

/**
 * The protocol inspector: the frames inside TLS on the left, the selected frame's fields and
 * bytes on the right, with the field under the cursor highlighted in both.
 *
 * <p>Both dividers are draggable and remembered between runs: the one between the frame log and
 * the dissector, and the one between the field cards and the hex dump. A pane dragged smaller
 * scrolls rather than clipping its text.
 */
public final class WireInspectorDrawer extends JPanel {

    /** Fraction of the drawer width given to the frame log. */
    private static final float DEFAULT_COLUMN_FRACTION = 0.5f;
    /** Fraction of the right column given to the field cards. */
    private static final float DEFAULT_PILLS_FRACTION = 0.32f;
    private static final float MIN_FRACTION = 0.05f;
    private static final float MAX_FRACTION = 0.95f;
    /** Both columns still show both panes at this height. */
    private static final int MINIMUM_DRAWER_HEIGHT = 260;
    /** Height the field cards need for the label, decoded value, field name and hex chip. */
    private static final int PILL_CONTENT_HEIGHT = 96;
    private static final Preferences PREFS = openPreferences();

    /** Which remembered share a divider controls. */
    private enum Share { COLUMN, PILLS }

    private final List<DissectedFrame> frames = new ArrayList<>();

    private DissectedFrame selectedFrame;
    private int selectedSegmentIndex = 0;
    private boolean updatingSelection = false;

    private final JPanel leftCard;
    private final JPanel rightCard;
    private final FrameLogTableModel frameTableModel = new FrameLogTableModel();
    private final JTable frameTable;

    private final JLabel inspectorHeaderTitle = new JLabel("Frame Dissector");
    private final JLabel inspectorSpecNote = new JLabel("");
    private final PacketPillsCanvas pillsCanvas = new PacketPillsCanvas();
    private final HexAsciiInspectorCanvas hexCanvas = new HexAsciiInspectorCanvas();
    private final JPanel fieldSummaryBar = new JPanel(new BorderLayout(10, 0));
    private final JLabel fieldSummaryBadge = new JLabel();
    private final JLabel fieldSummaryValue = new JLabel();

    private JSplitPane columnSplit;
    private JSplitPane rightSplit;
    /** The frame log's header hint: which server the frames were exchanged with. */
    private JLabel serverHintLabel;
    private float columnFraction = loadFraction("inspector.columnFraction", DEFAULT_COLUMN_FRACTION);
    private float pillsFraction = loadFraction("inspector.pillsFraction", DEFAULT_PILLS_FRACTION);
    /** True while the layout is applying a fraction, so that's not mistaken for a user drag. */
    private boolean applyingSplitFractions = false;

    public WireInspectorDrawer() {
        setLayout(new BorderLayout());
        setBackground(WorkbenchTheme.BORDER_SUBTLE);
        setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, WorkbenchTheme.BORDER_STRONG));
        setPreferredSize(new Dimension(1440, 355));
        // Tall enough that both columns can show both of their panes at their minimum heights.
        setMinimumSize(new Dimension(800, 260));

        frameTable = createFrameLogTable();
        buildFieldSummaryBar();

        leftCard = buildFrameLogCard();
        rightCard = buildRightDissectorAndHexCard();
        // Readable minima for either column, so a drag can't crush one of them.
        leftCard.setMinimumSize(new Dimension(340, 220));
        rightCard.setMinimumSize(new Dimension(380, 220));

        // The two columns share a draggable divider, just like the panes inside them.
        columnSplit = new FractionalSplitPane(Share.COLUMN, JSplitPane.HORIZONTAL_SPLIT, leftCard, rightCard);
        add(columnSplit, BorderLayout.CENTER);
    }

    public DissectedFrame getSelectedFrame() {
        return selectedFrame;
    }

    public int getSelectedSegmentIndex() {
        return selectedSegmentIndex;
    }

    /** Shows which server the frames in the log were exchanged with. */
    public void setServerEndpoint(String endpoint) {
        if (serverHintLabel != null) {
            serverHintLabel.setText(endpoint);
        }
    }

    public void setFrames(List<DissectedFrame> newFrames, int defaultFrameIndex, int defaultSegmentIndex) {
        frames.clear();
        frames.addAll(newFrames);
        frameTableModel.fireTableDataChanged();

        if (!frames.isEmpty()) {
            int idx = Math.max(0, Math.min(frames.size() - 1, defaultFrameIndex));
            updatingSelection = true;
            frameTable.setRowSelectionInterval(idx, idx);
            updatingSelection = false;
            selectFrame(frames.get(idx), defaultSegmentIndex);
        }
    }

    public static final int MAX_FRAMES = 500;

    public void appendFrame(DissectedFrame frame, boolean autoSelect) {
        boolean removedHead = false;
        if (frames.size() >= MAX_FRAMES) {
            frames.remove(0);
            removedHead = true;
        }
        frames.add(frame);
        int newIdx = frames.size() - 1;

        if (removedHead) {
            frameTableModel.fireTableRowsDeleted(0, 0);
        }
        frameTableModel.fireTableRowsInserted(newIdx, newIdx);

        if (autoSelect || selectedFrame == null) {
            updatingSelection = true;
            frameTable.setRowSelectionInterval(newIdx, newIdx);
            updatingSelection = false;
            selectFrame(frame, 0);
        }
    }

    public void selectFrame(DissectedFrame frame, int segmentIndex) {
        this.selectedFrame = frame;
        if (frame != null && !frame.segments().isEmpty()) {
            this.selectedSegmentIndex = Math.max(0, Math.min(frame.segments().size() - 1, segmentIndex));
        } else {
            this.selectedSegmentIndex = 0;
        }

        // Keep the frame log's row selection in step.
        if (frame != null && !updatingSelection) {
            updatingSelection = true;
            for (int i = 0; i < frames.size(); i++) {
                if (frames.get(i).sequenceId() == frame.sequenceId()) {
                    frameTable.setRowSelectionInterval(i, i);
                    break;
                }
            }
            updatingSelection = false;
        }

        updateInspectorLabels();
        pillsCanvas.repaint();
        hexCanvas.revalidate();
        hexCanvas.repaint();
        hexCanvas.scrollToActiveSegment();
    }

    private void updateInspectorLabels() {
        if (selectedFrame == null) {
            inspectorHeaderTitle.setText("Frame Dissector");
            inspectorSpecNote.setText("");
            updateFieldSummary(null);
            return;
        }
        inspectorHeaderTitle.setText(String.format("%s  ·  %s  ·  %,d B",
                selectedFrame.operationName(), selectedFrame.direction().badge, selectedFrame.totalWireBytes()));
        List<FrameSegment> segs = selectedFrame.segments();
        FrameSegment active = (!segs.isEmpty() && selectedSegmentIndex >= 0 && selectedSegmentIndex < segs.size())
                ? segs.get(selectedSegmentIndex)
                : null;
        if (active != null) {
            inspectorSpecNote.setText(active.byteRangeLabel() + "  —  " + active.specificationNote());
        } else {
            inspectorSpecNote.setText(selectedFrame.summary());
        }
        updateFieldSummary(active);
    }

    private JPanel buildFrameLogCard() {
        JPanel header = new JPanel(new BorderLayout());
        header.setBackground(WorkbenchTheme.BG_ELEVATED);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(5, 14, 5, 14)
        ));
        // Under TLS the socket carries ciphertext. These are the frames inside it, as this
        // client wrote and read them; the title says so.
        JLabel title = new JLabel("Frames inside TLS");
        title.setToolTipText("Each frame as this client wrote or read it, before encryption and after decryption. File content is not shown.");
        title.setFont(WorkbenchTheme.uiBold(11.5f));
        title.setForeground(WorkbenchTheme.TEXT_PRIMARY);

        JLabel hint = WorkbenchTheme.plainText(new JLabel());
        hint.setFont(WorkbenchTheme.monoRegular(10.5f));
        hint.setForeground(WorkbenchTheme.TEXT_MUTED);
        serverHintLabel = hint;

        header.add(title, BorderLayout.WEST);
        header.add(hint, BorderLayout.EAST);

        JScrollPane tableScroll = new JScrollPane(frameTable);
        tableScroll.setBorder(BorderFactory.createEmptyBorder());
        tableScroll.getViewport().setBackground(WorkbenchTheme.BG_PANEL);
        tableScroll.setMinimumSize(new Dimension(200, 80));

        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(WorkbenchTheme.BG_PANEL);
        card.add(header, BorderLayout.NORTH);
        card.add(tableScroll, BorderLayout.CENTER);
        return card;
    }

    private JPanel buildRightDissectorAndHexCard() {
        JPanel card = new JPanel(new BorderLayout(0, 0));
        card.setBackground(WorkbenchTheme.BG_PANEL);

        // Header bar
        JPanel header = new JPanel(new BorderLayout(8, 2));
        header.setBackground(WorkbenchTheme.BG_ELEVATED);
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(7, 14, 7, 14)
        ));

        inspectorHeaderTitle.setFont(WorkbenchTheme.uiBold(12.0f));
        inspectorHeaderTitle.setForeground(WorkbenchTheme.TEXT_PRIMARY);

        inspectorSpecNote.setFont(WorkbenchTheme.monoRegular(10.5f));
        inspectorSpecNote.setForeground(WorkbenchTheme.TEXT_SECONDARY);

        header.add(inspectorHeaderTitle, BorderLayout.NORTH);
        header.add(inspectorSpecNote, BorderLayout.SOUTH);

        // Top of the split: Packet Breakdown Field Cards. The cards keep their content height
        // inside a scroller, so a pane dragged small scrolls instead of cutting text off.
        pillsCanvas.setPreferredSize(new Dimension(680, PILL_CONTENT_HEIGHT));
        pillsCanvas.setMinimumSize(new Dimension(200, PILL_CONTENT_HEIGHT));

        JScrollPane pillsScroll = new JScrollPane(pillsCanvas);
        pillsScroll.setBorder(BorderFactory.createEmptyBorder());
        pillsScroll.getViewport().setBackground(WorkbenchTheme.BG_PANEL);
        pillsScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        pillsScroll.getVerticalScrollBar().setUnitIncrement(12);
        pillsScroll.setMinimumSize(new Dimension(200, 72));

        // Bottom of the split: Dual Hex / ASCII Inspector with full-payload scroll support and
        // the selected-field summary bar pinned below it.
        JScrollPane hexScroll = new JScrollPane(hexCanvas);
        hexScroll.setBorder(BorderFactory.createEmptyBorder());
        hexScroll.getViewport().setBackground(WorkbenchTheme.BG_HEX_SURFACE);
        hexScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        hexScroll.getVerticalScrollBar().setUnitIncrement(22);
        hexScroll.setMinimumSize(new Dimension(200, 110));

        JPanel hexContainer = new JPanel(new BorderLayout());
        hexContainer.setBackground(WorkbenchTheme.BG_HEX_SURFACE);
        hexContainer.setMinimumSize(new Dimension(200, 132));
        hexContainer.add(hexScroll, BorderLayout.CENTER);
        hexContainer.add(fieldSummaryBar, BorderLayout.SOUTH);

        rightSplit = new FractionalSplitPane(Share.PILLS, JSplitPane.VERTICAL_SPLIT, pillsScroll, hexContainer);
        card.add(header, BorderLayout.NORTH);
        card.add(rightSplit, BorderLayout.CENTER);
        return card;
    }

    /**
     * A draggable divider whose position is a remembered fraction of the pane's size. The fraction
     * is reapplied on every layout pass — rather than from a resize listener — so the divider, the
     * children and offscreen captures stay consistent in a single pass: a resize listener runs
     * after the split has already positioned its children, showing one stale frame. Works for both
     * orientations: the two column dividers (vertical) and the left/right divider (horizontal).
     */
    private final class FractionalSplitPane extends JSplitPane {
        private final Share share;

        FractionalSplitPane(Share share, int orientation, JComponent first, JComponent second) {
            super(orientation, first, second);
            this.share = share;
            setBorder(null);
            setDividerSize(4);
            setContinuousLayout(true);
            setResizeWeight(0); // the first pane keeps its share; the second takes the slack
            setBackground(WorkbenchTheme.BORDER_SUBTLE);
            addPropertyChangeListener(DIVIDER_LOCATION_PROPERTY, evt -> {
                if (applyingSplitFractions) return;
                int extent = dividerExtent();
                if (extent <= 0) return;
                float fraction = clampFraction(getDividerLocation() / (float) extent);
                setShareFraction(share, fraction);
                saveFraction(prefKey(share), fraction);
            });
        }

        @Override
        public void doLayout() {
            applyFraction();
            super.doLayout();
        }

        /** Places the divider at this pane's remembered share of its current size. */
        void applyFraction() {
            int extent = dividerExtent();
            if (extent <= 0) return;
            boolean horizontal = getOrientation() == HORIZONTAL_SPLIT;
            Component first = horizontal ? getLeftComponent() : getTopComponent();
            Component second = horizontal ? getRightComponent() : getBottomComponent();
            int room = extent - getDividerSize();
            // Each side keeps at least its minimum size when there is room for both; JSplitPane
            // enforces that only while dragging, not when code sets the location.
            int firstMinimum = Math.min(minimumAlong(first, horizontal), room);
            int highest = Math.max(firstMinimum, room - minimumAlong(second, horizontal));
            int requested = Math.round(shareFraction(share) * extent);
            int location = Math.max(0, Math.max(firstMinimum, Math.min(highest, requested)));
            if (location != getDividerLocation()) {
                applyingSplitFractions = true;
                try {
                    setDividerLocation(location);
                } finally {
                    applyingSplitFractions = false;
                }
            }
        }

        private int dividerExtent() {
            return getOrientation() == HORIZONTAL_SPLIT ? getWidth() : getHeight();
        }

        private static int minimumAlong(Component component, boolean horizontal) {
            Dimension minimum = component.getMinimumSize();
            return horizontal ? minimum.width : minimum.height;
        }
    }

    private float shareFraction(Share share) {
        return switch (share) {
            case COLUMN -> columnFraction;
            case PILLS -> pillsFraction;
        };
    }

    private void setShareFraction(Share share, float fraction) {
        switch (share) {
            case COLUMN -> columnFraction = fraction;
            case PILLS -> pillsFraction = fraction;
        }
    }

    private static String prefKey(Share share) {
        return switch (share) {
            case COLUMN -> "inspector.columnFraction";
            case PILLS -> "inspector.pillsFraction";
        };
    }

    private void buildFieldSummaryBar() {
        fieldSummaryBar.setBackground(WorkbenchTheme.BG_ELEVATED);
        fieldSummaryBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(4, 14, 4, 14)
        ));
        fieldSummaryBadge.setFont(WorkbenchTheme.uiBold(11.0f));
        fieldSummaryValue.setFont(WorkbenchTheme.monoRegular(10.5f));
        fieldSummaryValue.setForeground(WorkbenchTheme.TEXT_PRIMARY);
        fieldSummaryBar.add(fieldSummaryBadge, BorderLayout.WEST);
        fieldSummaryBar.add(fieldSummaryValue, BorderLayout.CENTER);
        fieldSummaryBar.setVisible(false);
    }

    private void updateFieldSummary(FrameSegment segment) {
        fieldSummaryBar.setVisible(segment != null);
        if (segment == null) return;
        boolean errorSegment = segment.kind() == SegmentKind.ERROR_CODE
                && selectedFrame != null && selectedFrame.isErrorFrame();
        fieldSummaryBadge.setForeground(errorSegment
                ? WorkbenchTheme.DANGER_TEXT : WorkbenchTheme.ACCENT_TEXT);
        fieldSummaryBadge.setText(segment.label() + " (" + segment.byteRangeLabel() + ")");
        fieldSummaryValue.setText("Decoded: " + segment.decodedValue());
    }

    // ------------------------------------------------------------- remembered proportions

    /** The inspector drawer height from the last session, so the window reopens looking the same. */
    public static int savedDrawerHeight(int fallback) {
        if (PREFS == null) return fallback;
        try {
            return Math.max(MINIMUM_DRAWER_HEIGHT, PREFS.getInt("inspector.drawerHeight", fallback));
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    /** Remembers the inspector drawer height for the next session. */
    public static void rememberDrawerHeight(int height) {
        if (PREFS == null) return;
        try {
            PREFS.putInt("inspector.drawerHeight", Math.max(MINIMUM_DRAWER_HEIGHT, height));
        } catch (RuntimeException ignored) {
        }
    }

    private static Preferences openPreferences() {
        return portus.workbench.model.AppData.preferences(); // null: sizes just won't persist
    }

    private static float loadFraction(String key, float fallback) {
        if (PREFS == null) return fallback;
        try {
            return clampFraction(PREFS.getFloat(key, fallback));
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private static void saveFraction(String key, float fraction) {
        if (PREFS == null) return;
        try {
            PREFS.putFloat(key, clampFraction(fraction));
        } catch (RuntimeException ignored) {
        }
    }

    private static float clampFraction(float fraction) {
        return Math.max(MIN_FRACTION, Math.min(MAX_FRACTION, fraction));
    }

    private JTable createFrameLogTable() {
        JTable table = new JTable(frameTableModel);
        table.setBackground(WorkbenchTheme.BG_PANEL);
        table.setForeground(WorkbenchTheme.TEXT_PRIMARY);
        table.setSelectionBackground(WorkbenchTheme.BG_SELECTION);
        table.setSelectionForeground(WorkbenchTheme.TEXT_ON_SELECTION);
        table.setRowHeight(24);
        table.setShowHorizontalLines(false);
        table.setShowVerticalLines(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);

        JTableHeader header = table.getTableHeader();
        header.setReorderingAllowed(false);
        header.setPreferredSize(new Dimension(100, 22));
        header.setDefaultRenderer(new DefaultTableCellRenderer() {
            {
                WorkbenchTheme.plainText(this);
            }

            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(t, value, isSelected, hasFocus, row, column);
                lbl.setBackground(WorkbenchTheme.BG_PANEL);
                lbl.setForeground(WorkbenchTheme.TEXT_MUTED);
                lbl.setFont(WorkbenchTheme.uiBold(10.5f));
                lbl.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                        new EmptyBorder(0, 10, 0, 10)
                ));
                return lbl;
            }
        });

        TableColumnModel cols = table.getColumnModel();
        // Fixed-format columns are sized to their widest typical value in the font they're drawn
        // in (so they fit with any platform's fonts); Summary takes the rest.
        FontMetrics mono = table.getFontMetrics(WorkbenchTheme.monoRegular(10.5f));
        String[] widest = {"#1000", "00:00:00.000", "↓ RX", "LIST_REPLY (2)", "65,536 B"};
        for (int i = 0; i < widest.length; i++) {
            int width = mono.stringWidth(widest[i]) + 20; // 8 px padding each side, plus slack
            cols.getColumn(i).setMinWidth(width);
            cols.getColumn(i).setMaxWidth(width);
            cols.getColumn(i).setPreferredWidth(width);
        }
        cols.getColumn(5).setPreferredWidth(300); // Summary

        DefaultTableCellRenderer renderer = new DefaultTableCellRenderer() {
            {
                WorkbenchTheme.plainText(this); // cells show frame contents: never as HTML
            }

            @Override
            public Component getTableCellRendererComponent(
                    JTable t, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
                JLabel lbl = (JLabel) super.getTableCellRendererComponent(t, value, isSelected, false, row, column);
                DissectedFrame f = row < frames.size() ? frames.get(row) : null;
                if (isSelected) {
                    lbl.setBackground(WorkbenchTheme.BG_SELECTION);
                    lbl.setForeground(WorkbenchTheme.TEXT_ON_SELECTION);
                } else {
                    lbl.setBackground(row % 2 == 0 ? WorkbenchTheme.BG_PANEL : WorkbenchTheme.BG_ROW_ALT);
                    if (f != null && f.isErrorFrame()) {
                        lbl.setForeground(WorkbenchTheme.DANGER_TEXT);
                    } else if (column == 3) {
                        lbl.setForeground(WorkbenchTheme.TEXT_PRIMARY);
                    } else {
                        lbl.setForeground(WorkbenchTheme.TEXT_SECONDARY);
                    }
                }
                lbl.setBorder(new EmptyBorder(0, 8, 0, 8));
                lbl.setFont(column == 5 ? WorkbenchTheme.uiRegular(11.5f) : WorkbenchTheme.monoRegular(10.5f));
                return lbl;
            }
        };

        for (int i = 0; i < cols.getColumnCount(); i++) {
            cols.getColumn(i).setCellRenderer(renderer);
        }
        table.setAutoCreateColumnsFromModel(false);

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && !updatingSelection) {
                int row = table.getSelectedRow();
                if (row >= 0 && row < frames.size()) {
                    selectFrame(frames.get(row), 0);
                }
            }
        });

        table.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_J, 0), "next_frame_row");
        table.getActionMap().put("next_frame_row", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = table.getSelectedRow();
                if (r < table.getRowCount() - 1) table.setRowSelectionInterval(r + 1, r + 1);
            }
        });
        table.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_K, 0), "prev_frame_row");
        table.getActionMap().put("prev_frame_row", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = table.getSelectedRow();
                if (r > 0) table.setRowSelectionInterval(r - 1, r - 1);
            }
        });

        return table;
    }

    private final class FrameLogTableModel extends AbstractTableModel {
        private final String[] COLS = {"#", "Time", "Dir", "Frame", "Length", "Summary"};

        @Override
        public int getRowCount() {
            return frames.size();
        }

        @Override
        public int getColumnCount() {
            return COLS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            DissectedFrame f = frames.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> "#" + f.sequenceId();
                case 1 -> f.formattedTimestamp();
                case 2 -> f.direction() == Direction.TX ? "↑ TX" : "↓ RX";
                case 3 -> f.badgeText();
                case 4 -> String.format("%,d B", f.totalWireBytes());
                case 5 -> f.summary();
                default -> "";
            };
        }
    }

    /**
     * Renders clean, neutral field cards for the selected binary frame.
     * Only the currently selected field card uses the system accent highlight.
     */
    private final class PacketPillsCanvas extends JComponent implements Scrollable {
        private final List<Rectangle> pillBounds = new ArrayList<>();
        private int hoveredPillIndex = -1;

        PacketPillsCanvas() {
            setCursor(Cursor.getDefaultCursor());
            setFocusable(true);
            MouseAdapter mouseHandler = new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    requestFocusInWindow();
                    for (int i = 0; i < pillBounds.size(); i++) {
                        if (pillBounds.get(i).contains(e.getPoint())) {
                            selectedSegmentIndex = i;
                            updateInspectorLabels();
                            repaint();
                            hexCanvas.repaint();
                            break;
                        }
                    }
                }

                @Override
                public void mouseMoved(MouseEvent e) {
                    int hovered = -1;
                    for (int i = 0; i < pillBounds.size(); i++) {
                        if (pillBounds.get(i).contains(e.getPoint())) {
                            hovered = i;
                            break;
                        }
                    }
                    if (hovered != hoveredPillIndex) {
                        hoveredPillIndex = hovered;
                        repaint();
                    }
                }

                @Override
                public void mouseExited(MouseEvent e) {
                    if (hoveredPillIndex != -1) {
                        hoveredPillIndex = -1;
                        repaint();
                    }
                }
            };
            addMouseListener(mouseHandler);
            addMouseMotionListener(mouseHandler);

            // Arrow keys must keep working with the cards inside a scroller: WHEN_FOCUSED
            // bindings win over the scroll pane's own key bindings, which a KeyListener would
            // lose the event to.
            bindSegmentKey(KeyEvent.VK_LEFT, -1);
            bindSegmentKey(KeyEvent.VK_H, -1);
            bindSegmentKey(KeyEvent.VK_RIGHT, 1);
            bindSegmentKey(KeyEvent.VK_L, 1);
        }

        private void bindSegmentKey(int keyCode, int delta) {
            String action = delta < 0 ? "segmentPrevious" : "segmentNext";
            getInputMap(WHEN_FOCUSED).put(KeyStroke.getKeyStroke(keyCode, 0), action);
            getActionMap().put(action, new AbstractAction() {
                @Override
                public void actionPerformed(ActionEvent e) {
                    moveSelection(delta);
                }
            });
        }

        private void moveSelection(int delta) {
            if (selectedFrame == null || selectedFrame.segments().isEmpty()) return;
            int maxSeg = Math.min(selectedFrame.segments().size(), 6);
            selectedSegmentIndex = delta < 0
                    ? Math.max(0, selectedSegmentIndex - 1)
                    : Math.min(maxSeg - 1, selectedSegmentIndex + 1);
            updateInspectorLabels();
            repaint();
            hexCanvas.repaint();
        }

        @Override
        public javax.accessibility.AccessibleContext getAccessibleContext() {
            if (accessibleContext == null) {
                accessibleContext = new JComponent.AccessibleJComponent() {
                    @Override
                    public String getAccessibleName() {
                        return "Packet Field Breakdown Canvas";
                    }
                    @Override
                    public String getAccessibleDescription() {
                        if (selectedFrame == null || selectedFrame.segments().isEmpty()) return "No frame selected";
                        FrameSegment seg = selectedFrame.segments().get(Math.min(selectedSegmentIndex, selectedFrame.segments().size() - 1));
                        return "Selected segment: " + seg.label() + ", Decoded: " + seg.decodedValue();
                    }
                    @Override
                    public javax.accessibility.AccessibleRole getAccessibleRole() {
                        return javax.accessibility.AccessibleRole.PANEL;
                    }
                };
            }
            return accessibleContext;
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);

            pillBounds.clear();
            if (selectedFrame == null || selectedFrame.segments().isEmpty()) {
                g2.dispose();
                return;
            }

            int w = getWidth();
            int h = getHeight();
            int padX = 12;
            int padY = 8;

            List<FrameSegment> segs = selectedFrame.segments();
            int count = Math.min(segs.size(), 6);
            int gap = 8;
            int pillW = (w - padX * 2 - (count - 1) * gap) / Math.max(1, count);
            int pillH = h - padY * 2;

            for (int i = 0; i < count; i++) {
                FrameSegment seg = segs.get(i);
                int px = padX + i * (pillW + gap);
                int py = padY;
                Rectangle rect = new Rectangle(px, py, pillW, pillH);
                pillBounds.add(rect);

                boolean isSelected = (i == selectedSegmentIndex);
                boolean isHovered = (i == hoveredPillIndex && !isSelected);
                boolean isErrorSeg = seg.kind() == SegmentKind.ERROR_CODE && selectedFrame.isErrorFrame();
                Color activeAccent = isErrorSeg ? WorkbenchTheme.DANGER_TEXT : WorkbenchTheme.ACCENT_TEXT;

                g2.setColor(isSelected
                        ? (isErrorSeg ? WorkbenchTheme.BG_DANGER_TINT : WorkbenchTheme.BG_ACCENT_TINT)
                        : (isHovered ? WorkbenchTheme.BG_HOVER : WorkbenchTheme.BG_ELEVATED));
                g2.fill(new RoundRectangle2D.Float(px, py, pillW, pillH, 7, 7));

                g2.setColor(isSelected ? activeAccent : (isHovered ? WorkbenchTheme.BORDER_STRONG : WorkbenchTheme.BORDER_SUBTLE));
                g2.setStroke(new BasicStroke(isSelected ? 1.5f : 1.0f));
                g2.draw(new RoundRectangle2D.Float(px + 0.5f, py + 0.5f, pillW - 1, pillH - 1, 7, 7));
                g2.setStroke(new BasicStroke(1.0f));

                // Top row: Field label + compact byte offset badge
                String rangeStr = seg.byteLength() == 1
                        ? "[" + seg.byteOffset() + "]"
                        : "[" + seg.byteOffset() + ".." + (seg.byteOffset() + seg.byteLength() - 1) + "]";
                g2.setFont(WorkbenchTheme.monoRegular(9.5f));
                FontMetrics fmRange = g2.getFontMetrics();
                int rangeW = fmRange.stringWidth(rangeStr);
                g2.setColor(WorkbenchTheme.TEXT_MUTED);
                g2.drawString(rangeStr, px + pillW - rangeW - 8, py + 17);

                g2.setFont(WorkbenchTheme.uiBold(10.5f));
                g2.setColor(isSelected ? activeAccent : WorkbenchTheme.TEXT_SECONDARY);
                int maxLabelW = Math.max(20, pillW - rangeW - 22);
                String labelText = truncateToWidth(seg.label(), g2.getFontMetrics(), maxLabelW);
                g2.drawString(labelText, px + 9, py + 17);

                // Middle: Decoded value
                g2.setFont(WorkbenchTheme.monoBold(11.5f));
                g2.setColor(WorkbenchTheme.TEXT_PRIMARY);
                String decoded = truncateToWidth(seg.decodedValue(), g2.getFontMetrics(), pillW - 18);
                g2.drawString(decoded, px + 10, py + 38);

                // Sub-label: Java / wire field name
                g2.setFont(WorkbenchTheme.uiRegular(10.5f));
                g2.setColor(WorkbenchTheme.TEXT_MUTED);
                String fieldName = truncateToWidth(seg.fieldName(), g2.getFontMetrics(), pillW - 18);
                g2.drawString(fieldName, px + 10, py + 52);

                // Bottom pill: Raw Hex bytes. Skipped only when the card genuinely can't fit it,
                // so the field name and decoded value are never painted over.
                int hexBoxY = py + pillH - 22;
                if (hexBoxY >= py + 56) {
                    g2.setColor(WorkbenchTheme.BG_HEX_SURFACE);
                    g2.fill(new RoundRectangle2D.Float(px + 7, hexBoxY, pillW - 14, 16, 4, 4));
                    g2.setFont(WorkbenchTheme.monoRegular(10.0f));
                    g2.setColor(isSelected ? activeAccent : WorkbenchTheme.TEXT_SECONDARY);
                    String hexText = truncateToWidth(seg.hexValue(), g2.getFontMetrics(), pillW - 22);
                    g2.drawString(hexText, px + 11, hexBoxY + 12);
                }
            }

            g2.dispose();
        }

        // Scrollable: fill the pane when it has room for the cards' content; keep the content
        // height and scroll when it doesn't, so no card text is ever cut off.

        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        @Override
        public int getScrollableUnitIncrement(Rectangle visibleRect, int orientation, int direction) {
            return 12;
        }

        @Override
        public int getScrollableBlockIncrement(Rectangle visibleRect, int orientation, int direction) {
            return Math.max(12, visibleRect.height - 12);
        }

        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        public boolean getScrollableTracksViewportHeight() {
            Container parent = getParent();
            return parent != null && parent.getHeight() >= getPreferredSize().height;
        }

        private String truncateToWidth(String text, FontMetrics fm, int maxWidth) {
            if (fm.stringWidth(text) <= maxWidth) return text;
            String ellipsis = "…";
            int len = text.length();
            while (len > 1 && fm.stringWidth(text.substring(0, len) + ellipsis) > maxWidth) {
                len--;
            }
            return text.substring(0, Math.max(1, len)) + ellipsis;
        }
    }

    /**
     * Clean, high-contrast Hex / ASCII Byte Inspector.
     * Non-selected bytes remain calm neutral gray; only the selected field's bytes highlight in system Blue/Red.
     */
    private final class HexAsciiInspectorCanvas extends JComponent {
        HexAsciiInspectorCanvas() {
            setCursor(Cursor.getDefaultCursor());
            setFocusable(true);
        }

        @Override
        public Dimension getPreferredSize() {
            int rows = 4;
            if (selectedFrame != null && selectedFrame.capturedBytes() != null) {
                rows = Math.max(4, (int) Math.ceil(selectedFrame.capturedBytes().length / 16.0));
            }
            FontMetrics fmMono = getFontMetrics(WorkbenchTheme.monoRegular(10.5f));
            int rowStepY = Math.max(22, fmMono.getHeight() + 4);
            int h = 42 + rows * rowStepY + 14;
            return new Dimension(560, h);
        }

        public void scrollToActiveSegment() {
            if (selectedFrame == null || selectedFrame.capturedBytes() == null) return;
            List<FrameSegment> segs = selectedFrame.segments();
            if (!segs.isEmpty() && selectedSegmentIndex >= 0 && selectedSegmentIndex < segs.size()) {
                FrameSegment activeSeg = segs.get(selectedSegmentIndex);
                FontMetrics fmMono = getFontMetrics(WorkbenchTheme.monoRegular(10.5f));
                int rowStepY = Math.max(22, fmMono.getHeight() + 4);
                int rowStartY = 42;
                int segRow = activeSeg.byteOffset() / 16;
                int targetY = rowStartY + segRow * rowStepY;
                // Show the field's row; for the first rows, show the column header with it
                // rather than scrolling it out of sight.
                int top = segRow < 2 ? 0 : targetY - 24;
                scrollRectToVisible(new Rectangle(0, top, getWidth(), targetY - top + rowStepY));
            }
        }

        @Override
        public javax.accessibility.AccessibleContext getAccessibleContext() {
            if (accessibleContext == null) {
                accessibleContext = new JComponent.AccessibleJComponent() {
                    @Override
                    public String getAccessibleName() {
                        return "Hex and ASCII Byte Inspector";
                    }
                    @Override
                    public String getAccessibleDescription() {
                        if (selectedFrame == null || selectedFrame.capturedBytes() == null) return "No byte dump";
                        return selectedFrame.capturedBytes().length + " raw wire bytes";
                    }
                    @Override
                    public javax.accessibility.AccessibleRole getAccessibleRole() {
                        return javax.accessibility.AccessibleRole.PANEL;
                    }
                };
            }
            return accessibleContext;
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);

            int w = getWidth();
            int h = getHeight();

            g2.setColor(WorkbenchTheme.BG_HEX_SURFACE);
            g2.fillRect(0, 0, w, h);

            // Column Header Strip
            g2.setColor(WorkbenchTheme.BG_ELEVATED);
            g2.fillRect(0, 0, w, 24);
            g2.setColor(WorkbenchTheme.BORDER_SUBTLE);
            g2.drawLine(0, 23, w, 23);

            g2.setFont(WorkbenchTheme.monoBold(10.0f));
            g2.setColor(WorkbenchTheme.TEXT_MUTED);
            int offsetColX = 12;
            int hexColX = 62;
            int hexBytePitch = 20;

            FontMetrics fmMono = g2.getFontMetrics(WorkbenchTheme.monoRegular(10.5f));
            int asciiPitch = Math.max(8, fmMono.charWidth('W') + 1);
            int asciiColX = hexColX + 16 * hexBytePitch + 18;

            g2.drawString("OFFSET", offsetColX, 15);
            for (int col = 0; col < 16; col++) {
                int bx = hexColX + col * hexBytePitch + (col >= 8 ? 6 : 0);
                g2.drawString(String.format("%02X", col), bx, 15);
            }
            g2.drawString("ASCII", asciiColX, 15);

            if (selectedFrame == null || selectedFrame.capturedBytes() == null) {
                g2.dispose();
                return;
            }

            byte[] raw = selectedFrame.capturedBytes();
            List<FrameSegment> segs = selectedFrame.segments();
            FrameSegment activeSeg = (!segs.isEmpty() && selectedSegmentIndex >= 0 && selectedSegmentIndex < segs.size())
                    ? segs.get(selectedSegmentIndex)
                    : null;

            boolean isErrorSeg = activeSeg != null
                    && activeSeg.kind() == SegmentKind.ERROR_CODE
                    && selectedFrame.isErrorFrame();
            Color highlightColor = isErrorSeg ? WorkbenchTheme.DANGER_TEXT : WorkbenchTheme.ACCENT_TEXT;

            int totalRows = Math.max(4, (int) Math.ceil(raw.length / 16.0));
            int rowStartY = 42;
            int rowStepY = Math.max(22, fmMono.getHeight() + 4);

            for (int row = 0; row < totalRows; row++) {
                int baseOffset = row * 16;
                int y = rowStartY + row * rowStepY;

                // Offset label
                g2.setFont(WorkbenchTheme.monoRegular(10.5f));
                g2.setColor(WorkbenchTheme.TEXT_MUTED);
                g2.drawString(String.format("%04X", baseOffset), offsetColX, y);

                // 16 Hex bytes + 16 ASCII chars
                for (int col = 0; col < 16; col++) {
                    int byteIdx = baseOffset + col;
                    int hx = hexColX + col * hexBytePitch + (col >= 8 ? 6 : 0);
                    int ax = asciiColX + col * asciiPitch;

                    if (byteIdx < raw.length) {
                        int b = raw[byteIdx] & 0xFF;
                        boolean isHighlighted = activeSeg != null && activeSeg.containsByteIndex(byteIdx);

                        if (isHighlighted) {
                            g2.setColor(WorkbenchTheme.withAlpha(highlightColor, 75));
                            g2.fill(new RoundRectangle2D.Float(hx - 2, y - 12, 18, 16, 4, 4));
                            g2.fill(new RoundRectangle2D.Float(ax - 1, y - 12, asciiPitch, 16, 3, 3));
                        }

                        g2.setFont(isHighlighted ? WorkbenchTheme.monoBold(10.5f) : WorkbenchTheme.monoRegular(10.5f));
                        g2.setColor(isHighlighted ? WorkbenchTheme.TEXT_PRIMARY : WorkbenchTheme.TEXT_SECONDARY);
                        g2.drawString(String.format("%02X", b), hx, y);

                        char ch = (b >= 32 && b <= 126) ? (char) b : '·';
                        g2.setColor(isHighlighted ? WorkbenchTheme.TEXT_PRIMARY : WorkbenchTheme.TEXT_MUTED);
                        g2.drawString(String.valueOf(ch), ax, y);
                    } else {
                        g2.setFont(WorkbenchTheme.monoRegular(10.0f));
                        g2.setColor(WorkbenchTheme.TEXT_GHOST);
                        g2.drawString("··", hx, y);
                        g2.drawString(" ", ax, y);
                    }
                }
            }

            // The selected-field summary is a real component pinned under this scroller
            // (see WireInspectorDrawer.buildFieldSummaryBar), so it stays visible at any size.

            g2.dispose();
        }
    }
}
