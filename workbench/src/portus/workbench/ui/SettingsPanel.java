package portus.workbench.ui;

import portus.workbench.model.SharingSettings;
import portus.workbench.model.SharingSettings.Access;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.nio.file.Path;
import java.util.List;

/**
 * The contents of Settings ({@link SettingsWindow}): what This Computer shares and with whom,
 * and the key this device connects with.
 *
 * <p>Every text here can come from someone else or from the disk: a device's name, a folder's
 * name and path. Each is drawn as plain text, never as markup.
 */
public final class SettingsPanel extends JPanel {

    private final SettingsWindow.Sharing sharing;
    private final SettingsWindow.Keys keys;
    private final JCheckBox share = new JCheckBox("Share This Computer");
    private final JLabel state = label("");
    private final JRadioButton home = new JRadioButton("Devices on your home network");
    private final JRadioButton local = new JRadioButton("Only this computer");
    private final JTextField address = value();
    private final JTextField fingerprint = value();
    private final JTextField pairing = value();
    private final FolderModel folders = new FolderModel();
    private final DeviceModel devices = new DeviceModel();
    private final JTable folderTable = table(folders);
    private final JTable deviceTable = table(devices);
    private final JLabel problem = label(" ");
    private final JTextField keyFile = value();
    private final JTextField keyLine = value();
    private final JTabbedPane tabs = new JTabbedPane();
    private boolean refreshing;

    public SettingsPanel(SettingsWindow.Sharing sharing, SettingsWindow.Keys keys) {
        super(new BorderLayout());
        this.sharing = sharing;
        this.keys = keys;
        tabs.addTab("Sharing", sharingTab());
        tabs.addTab("This Device's Key", keyTab());
        add(tabs, BorderLayout.CENTER);
        // The connected count changes while the window is open.
        new Timer(1_000, e -> {
            if (isShowing()) showState();
        }).start();
    }

    void select(int tab) {
        tabs.setSelectedIndex(tab);
    }

    // ------------------------------------------------------------------ sharing

    private JComponent sharingTab() {
        share.addActionListener(e -> {
            if (refreshing) return;
            share.setEnabled(false);
            sharing.turn(share.isSelected());
        });
        ButtonGroup reach = new ButtonGroup();
        reach.add(home);
        reach.add(local);
        home.addActionListener(e -> {
            if (!refreshing) sharing.reach(true);
        });
        local.addActionListener(e -> {
            if (!refreshing) sharing.reach(false);
        });
        problem.setForeground(WorkbenchTheme.DANGER_TEXT);

        JPanel top = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(0, 0, 6, 10);
        c.gridx = 0;
        c.gridy = 0;
        top.add(share, c);
        c.gridx = 1;
        c.gridwidth = 2;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        top.add(state, c);
        c.gridwidth = 1;
        c.weightx = 0;
        c.fill = GridBagConstraints.NONE;
        row(top, 1, "Reachable by", radios(), null);
        // The name goes beside the first choice, not between the two.
        Component reachName = top.getComponent(top.getComponentCount() - 2);
        GridBagConstraints atFirst = ((GridBagLayout) top.getLayout()).getConstraints(reachName);
        atFirst.anchor = GridBagConstraints.FIRST_LINE_START;
        atFirst.insets = new Insets(Math.max(0, (home.getPreferredSize().height - reachName.getPreferredSize().height) / 2), 0, 6, 10);
        ((GridBagLayout) top.getLayout()).setConstraints(reachName, atFirst);
        row(top, 2, "Address", address, copy(address));
        JButton replace = new JButton("Replace…");
        replace.addActionListener(e -> sharing.replaceServerKey());
        JPanel keyActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        keyActions.add(copy(fingerprint));
        keyActions.add(replace);
        row(top, 3, "Server key", fingerprint, keyActions);
        row(top, 4, "Pairing code", pairing, copy(pairing));

        JButton addFolder = new JButton("Add Folder…");
        addFolder.addActionListener(e -> addFolder());
        JButton removeFolder = new JButton("Remove");
        removeFolder.addActionListener(e -> removeFolder());
        JButton addDevice = new JButton("Add Device…");
        addDevice.addActionListener(e -> addDevice());
        JButton removeDevice = new JButton("Remove");
        removeDevice.addActionListener(e -> removeDevice());

        JPanel lists = new JPanel(new GridLayout(2, 1, 0, 12));
        lists.add(section("Folders", folderTable, addFolder, removeFolder));
        lists.add(section("Devices", deviceTable, addDevice, removeDevice));

        JPanel panel = new JPanel(new BorderLayout(0, 10));
        panel.setBorder(new EmptyBorder(14, 16, 12, 16));
        panel.add(top, BorderLayout.NORTH);
        panel.add(lists, BorderLayout.CENTER);
        panel.add(problem, BorderLayout.SOUTH);
        return panel;
    }

    private JComponent radios() {
        // One under the other: side by side, a narrow window hid the second.
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        home.setAlignmentX(LEFT_ALIGNMENT);
        local.setAlignmentX(LEFT_ALIGNMENT);
        p.add(home);
        p.add(Box.createVerticalStrut(4));
        p.add(local);
        return p;
    }

    private static void row(JPanel panel, int y, String name, JComponent value, JComponent action) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridy = y;
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(0, 0, 6, 10);
        panel.add(label(name, WorkbenchTheme.TEXT_SECONDARY), c);
        c.gridx = 1;
        c.gridwidth = action == null ? 2 : 1; // a row without a button also has the buttons' column
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        panel.add(value, c);
        if (action != null) {
            c.gridx = 2;
            c.gridwidth = 1;
            c.weightx = 0;
            c.fill = GridBagConstraints.NONE;
            c.insets = new Insets(0, 0, 6, 0);
            panel.add(action, c);
        }
    }

    private static JComponent section(String title, JTable table, JButton add, JButton remove) {
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.add(add);
        buttons.add(remove);
        JPanel head = new JPanel(new BorderLayout());
        head.add(label(title, WorkbenchTheme.TEXT_SECONDARY), BorderLayout.WEST);
        head.add(buttons, BorderLayout.EAST);
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.add(head, BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        return panel;
    }

    /** Shows the settings as they are now. Called after every change, by this window or the app. */
    public void refresh() {
        refreshing = true;
        try {
            SharingSettings settings = sharing.settings();
            share.setSelected(sharing.on());
            share.setEnabled(true);
            home.setSelected(settings.homeNetwork());
            local.setSelected(!settings.homeNetwork());
            String fp = sharing.serverFingerprint();
            show(fingerprint, fp == null ? "made when sharing is first turned on" : fp);
            folders.show(settings.folders());
            devices.show(settings.folders(), settings.devices());
            if (deviceTable.getColumnModel().getColumnCount() > 0) {
                javax.swing.table.TableColumn status = deviceTable.getColumnModel().getColumn(STATUS);
                status.setCellRenderer(new StatusRenderer());
                status.setMinWidth(26);
                status.setMaxWidth(26);
                JComboBox<Access> choices = new JComboBox<>(Access.values());
                WorkbenchTheme.plainText(choices);
                // One click opens the choices, not one to start editing and another to open them.
                choices.addAncestorListener(new javax.swing.event.AncestorListener() {
                    public void ancestorAdded(javax.swing.event.AncestorEvent e) {
                        SwingUtilities.invokeLater(() -> {
                            if (choices.isShowing()) choices.showPopup();
                        });
                    }

                    public void ancestorRemoved(javax.swing.event.AncestorEvent e) {
                    }

                    public void ancestorMoved(javax.swing.event.AncestorEvent e) {
                    }
                });
                for (int i = FIRST_FOLDER; i < deviceTable.getColumnCount(); i++) {
                    deviceTable.getColumnModel().getColumn(i).setCellEditor(new DefaultCellEditor(choices));
                    deviceTable.getColumnModel().getColumn(i).setCellRenderer(new AccessRenderer());
                }
            }
            showState();
            show(keyFile, keys.file() == null ? "none yet" : keys.file().toString());
            String line = keys.line();
            show(keyLine, line == null ? "shown once the key has been unlocked" : line);
        } finally {
            refreshing = false;
        }
    }

    private void showState() {
        String where = sharing.address();
        show(address, where != null ? where : sharing.settings().homeNetwork()
                ? "shown when sharing is on" : "this computer only");
        show(pairing, pairingCode(where, sharing.serverFingerprint()));
        devices.connected = sharing.connected();
        deviceTable.repaint();
        state.setText(SettingsWindow.stateText(sharing.on(), sharing.connected().size()));
        state.setForeground(sharing.on() ? WorkbenchTheme.SUCCESS_TEXT : WorkbenchTheme.TEXT_SECONDARY);
    }

    private void edit(SettingsWindow.Edit change) {
        String why = sharing.edit(change);
        problem.setText(why == null ? " " : why);
        refresh();
    }

    private void addFolder() {
        Path chosen = Dialogs.chooseFolder(this, null);
        if (chosen != null) edit(s -> s.addFolder(chosen));
    }

    private void removeFolder() {
        int row = folderTable.getSelectedRow();
        if (row < 0) return;
        String name = folders.rows.get(row).name();
        if (name.equals(SharingSettings.FIRST_FOLDER)) {
            problem.setText("This Computer's own folder is always shared; give devices no access to it instead");
            return;
        }
        edit(s -> s.removeFolder(name));
    }

    private void addDevice() {
        String line = Dialogs.askDeviceLine(this);
        if (line != null) edit(s -> s.addDevice(line));
    }

    private void removeDevice() {
        int row = deviceTable.getSelectedRow();
        if (row < 0) return;
        if (deviceTable.isEditing()) deviceTable.getCellEditor().cancelCellEditing();
        SharingSettings.Device device = devices.rows.get(row);
        edit(s -> s.removeDevice(device.fingerprint()));
    }

    // ------------------------------------------------------------------ this device's key

    private JComponent keyTab() {
        JButton make = new JButton("Make a New Key…");
        make.addActionListener(e -> keys.make());
        JButton choose = new JButton("Choose Key File…");
        choose.addActionListener(e -> {
            keys.choose();
            refresh();
        });
        JPanel grid = new JPanel(new GridBagLayout());
        row(grid, 0, "Key file", keyFile, null);
        row(grid, 1, "Line to add", keyLine, copy(keyLine));
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 1;
        c.gridy = 2;
        c.gridwidth = 2; // the Copy button's column too, or wider fonts cut the hint
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(0, 0, 14, 0);
        grid.add(label("On the other computer: Settings, Sharing, Add Device.", WorkbenchTheme.TEXT_SECONDARY), c);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        buttons.add(make);
        buttons.add(Box.createHorizontalStrut(8));
        buttons.add(choose);
        c.gridy = 3;
        grid.add(buttons, c);
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(new EmptyBorder(14, 16, 12, 16));
        panel.add(grid, BorderLayout.NORTH);
        return panel;
    }

    // ------------------------------------------------------------------ tables

    private final class FolderModel extends AbstractTableModel {
        List<SharingSettings.Folder> rows = List.of();

        void show(List<SharingSettings.Folder> folders) {
            rows = folders;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return 2;
        }

        @Override
        public String getColumnName(int column) {
            return column == 0 ? "Name" : "Folder";
        }

        @Override
        public Object getValueAt(int row, int column) {
            SharingSettings.Folder folder = rows.get(row);
            return column == 0 ? folder.name() : DualFileCommander.abbreviated(folder.path());
        }
    }

    /** The device table's columns: whether it is connected, its name, its key, then one per shared folder. */
    private static final int STATUS = 0, NAME = 1, KEY = 2, FIRST_FOLDER = 3;

    private final class DeviceModel extends AbstractTableModel {
        List<SharingSettings.Folder> folders = List.of();
        List<SharingSettings.Device> rows = List.of();
        /** The names of the devices connected now; read by the status column each time it is drawn. */
        java.util.Set<String> connected = java.util.Set.of();

        void show(List<SharingSettings.Folder> folders, List<SharingSettings.Device> devices) {
            boolean columns = !folders.equals(this.folders);
            this.folders = folders;
            rows = devices;
            if (columns) fireTableStructureChanged();
            else fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return FIRST_FOLDER + folders.size();
        }

        @Override
        public String getColumnName(int column) {
            return switch (column) {
                case STATUS -> "";
                case NAME -> "Name";
                case KEY -> "Key";
                default -> folders.get(column - FIRST_FOLDER).name();
            };
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == NAME || column >= FIRST_FOLDER;
        }

        @Override
        public Object getValueAt(int row, int column) {
            SharingSettings.Device device = rows.get(row);
            return switch (column) {
                case STATUS -> connected.contains(device.name());
                case NAME -> device.name();
                case KEY -> device.fingerprint();
                default -> device.accessTo(folders.get(column - FIRST_FOLDER).name());
            };
        }

        @Override
        public void setValueAt(Object value, int row, int column) {
            SharingSettings.Device device = rows.get(row);
            if (column == NAME) {
                String name = String.valueOf(value).strip();
                if (!name.equals(device.name())) edit(s -> s.renameDevice(device.fingerprint(), name));
            } else if (column >= FIRST_FOLDER && value instanceof Access access) {
                String folder = folders.get(column - FIRST_FOLDER).name();
                if (access != device.accessTo(folder)) edit(s -> s.setAccess(device.fingerprint(), folder, access));
            }
        }
    }

    /**
     * Connected or not: a filled green dot or a hollow grey ring, so the shape says it as well
     * as the colour. Not red: red means something failed, and a device that isn't connected
     * now is normal.
     */
    static final class StatusRenderer extends PlainRenderer {
        private boolean on;

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focused, int row, int column) {
            super.getTableCellRendererComponent(table, "", selected, focused, row, column);
            on = Boolean.TRUE.equals(value);
            setToolTipText(on ? "Connected" : "Not connected");
            getAccessibleContext().setAccessibleName(on ? "Connected" : "Not connected");
            return this;
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int d = 8, x = (getWidth() - d) / 2, y = (getHeight() - d) / 2;
            if (on) {
                g2.setColor(WorkbenchTheme.SUCCESS);
                g2.fillOval(x, y, d, d);
            } else {
                g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
                g2.setStroke(new BasicStroke(1.3f));
                g2.drawOval(x, y, d - 1, d - 1);
            }
            g2.dispose();
        }
    }

    /** What a device may do in a folder, drawn with a chevron so it reads as something to choose. */
    static final class AccessRenderer extends PlainRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focused, int row, int column) {
            super.getTableCellRendererComponent(table, value, selected, focused, row, column);
            setToolTipText("Click to choose: " + Access.NONE + ", " + Access.READ + " or " + Access.WRITE);
            setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 22));
            return this;
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(getForeground());
            g2.setStroke(new BasicStroke(1.4f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            int cx = getWidth() - 12, cy = getHeight() / 2;
            g2.drawPolyline(new int[]{cx - 4, cx, cx + 4}, new int[]{cy - 2, cy + 2, cy - 2}, 3);
            g2.dispose();
        }
    }

    private static JTable table(AbstractTableModel model) {
        JTable table = new JTable(model);
        table.setFillsViewportHeight(true);
        table.setRowHeight(24);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, new PlainRenderer());
        // A column is named after a shared folder, and a folder's name can be anything.
        javax.swing.table.TableCellRenderer header = table.getTableHeader().getDefaultRenderer();
        table.getTableHeader().setDefaultRenderer((t, value, selected, focused, row, column) -> {
            Component c = header.getTableCellRendererComponent(t, value, selected, focused, row, column);
            if (c instanceof JComponent j) WorkbenchTheme.plainText(j);
            return c;
        });
        table.getTableHeader().setReorderingAllowed(false);
        JTextField editor = WorkbenchTheme.plainText(new JTextField());
        table.setDefaultEditor(Object.class, new DefaultCellEditor(editor));
        return table;
    }

    /** A cell drawn as text, never as markup, with a long value's full text as its tooltip. */
    static class PlainRenderer extends DefaultTableCellRenderer {
        PlainRenderer() {
            WorkbenchTheme.plainText(this);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focused, int row, int column) {
            super.getTableCellRendererComponent(table, value, selected, focused, row, column);
            setToolTipText(value == null ? null : value.toString());
            return this;
        }
    }

    // ------------------------------------------------------------------ small parts

    private static JLabel label(String text) {
        return WorkbenchTheme.plainText(new JLabel(text));
    }

    private static JLabel label(String text, Color color) {
        JLabel l = label(text);
        l.setForeground(color);
        return l;
    }

    /** A value that can be selected and copied, but not edited. */
    /**
     * Fills a value field from its start, so a long value cut at the right edge still shows what
     * it is, and puts the whole value in its tooltip.
     */
    private static void show(JTextField field, String text) {
        field.setText(text);
        field.setCaretPosition(0);
        field.setToolTipText(text);
    }

    private static JTextField value() {
        JTextField field = WorkbenchTheme.plainText(new JTextField());
        field.setEditable(false);
        field.setBorder(null);
        field.setOpaque(false);
        field.setFont(WorkbenchTheme.monoRegular(12f));
        return field;
    }

    /**
     * What a device pastes to add this computer and trust its key from the first connection:
     * the first address and the key. A note instead while sharing is off or no address is known.
     */
    static String pairingCode(String address, String fingerprint) {
        if (address == null || fingerprint == null) return "shown when sharing is on";
        String first = address.split(", ")[0];
        int colon = first.lastIndexOf(':');
        try {
            return new portus.protocol.tls.Pairing(first.substring(0, colon), Integer.parseInt(first.substring(colon + 1)), fingerprint).toString();
        } catch (RuntimeException e) {
            return "no address to pair with";
        }
    }

    private static JButton copy(JTextField from) {
        JButton button = new JButton("Copy");
        button.addActionListener(e -> {
            try {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(from.getText()), null);
            } catch (IllegalStateException | SecurityException ignored) {
                // the clipboard is busy or not ours: the text can still be selected and copied
            }
        });
        return button;
    }

    /** For the app's failures that arrive after a question was answered: shown in the window if it is open. */
    public void showProblem(String why) {
        problem.setText(why == null ? " " : why);
    }
}
