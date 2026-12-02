package portus.workbench.ui;

import portus.workbench.model.SavedServers;
import portus.workbench.ui.WorkbenchToolbar.Endpoint;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;
import java.nio.file.Path;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * The server the right pane shows, at the start of that pane's path: a dot for the state of
 * the connection, the server's name, and a chevron. A click (or File ▸ Connect to Server…,
 * ⌘K) opens a panel listing This Computer and the servers used before, by the names given to
 * them, and below them the address and name of the one shown, to change either: a new address
 * connects to it, a new name for the server already connected just renames it. Names are kept
 * on this device only. For this computer's own server the panel also shows the folder it keeps
 * its files in, and moves it.
 */
public final class ServerPicker extends JButton {
    /** What the chip and the list call the server this app runs for itself. */
    public static final String THIS_COMPUTER_NAME = "This Computer";

    private final BiConsumer<Endpoint, String> onConnect;
    private Consumer<SavedServers.Saved> onForget = s -> { };
    private final JPopupMenu popup = new JPopupMenu();
    private final JPanel rows = new JPanel(new GridLayout(0, 1, 0, 2));
    private final JTextField field = new JTextField(22);
    private final JTextField nameField = new JTextField(22);
    private final JButton connect = new JButton("Connect");
    private final JLabel problem = WorkbenchTheme.plainText(new JLabel(" "));
    private String endpoint = WorkbenchToolbar.THIS_COMPUTER;
    private String shown = THIS_COMPUTER_NAME;
    private String name = "";
    private List<SavedServers.Saved> saved = List.of();
    private String status = "Not connected";
    private Color dot = WorkbenchTheme.TEXT_MUTED;
    private boolean hovered;
    /** This computer's server folder: shown, with Move…, only while that server is the one chosen. */
    private final JPanel bundledSection = new JPanel(new BorderLayout(8, 0));
    private final JLabel bundledFolder = WorkbenchTheme.plainText(new JLabel());
    private Supplier<Path> bundledFolderNow = () -> null;
    private Runnable onMoveBundledFolder = () -> { };
    /** How the connection shown is protected: one line, under the servers, while connected. */
    private final JTextArea security = Dialogs.text(" ", WorkbenchTheme.uiRegular(11.5f), 40);
    private String securityText;

    /**
     * {@code onConnect} is given the server picked and the name typed for it: null when it was
     * picked from the list (its name stays as it is), "" to clear it.
     */
    public ServerPicker(BiConsumer<Endpoint, String> onConnect) {
        this.onConnect = onConnect;
        setFocusPainted(false);
        setBorderPainted(false);
        setContentAreaFilled(false);
        setOpaque(false);
        setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        addMouseListener(new MouseAdapter() {
            @Override
            public void mouseEntered(MouseEvent e) {
                hovered = true;
                repaint();
            }

            @Override
            public void mouseExited(MouseEvent e) {
                hovered = false;
                repaint();
            }
        });
        addActionListener(e -> open());
        buildPopup();
        describe();
    }

    /** What the × beside a server in the list does: forget it (its name; its pinned key stays). */
    public void setOnForget(Consumer<SavedServers.Saved> onForget) {
        this.onForget = onForget;
    }

    private void buildPopup() {
        field.setFont(WorkbenchTheme.monoRegular(12f));
        field.setToolTipText("host, or host:port (3443 if no port is given), or the server's pairing code, portus://…");
        field.addActionListener(e -> connectFromField());
        field.getAccessibleContext().setAccessibleName("Server address");
        nameField.setFont(WorkbenchTheme.uiRegular(12f));
        nameField.setToolTipText("A name for this server, kept on this computer only");
        nameField.addActionListener(e -> connectFromField());
        nameField.getAccessibleContext().setAccessibleName("Server name");
        connect.addActionListener(e -> connectFromField());
        javax.swing.event.DocumentListener relabel = new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { relabel(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { relabel(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { relabel(); }
        };
        field.getDocument().addDocumentListener(relabel);
        nameField.getDocument().addDocumentListener(relabel);
        problem.setFont(WorkbenchTheme.uiRegular(11.5f));
        problem.setForeground(WorkbenchTheme.DANGER_TEXT);
        rows.setOpaque(false);

        JPanel form = new JPanel(new GridBagLayout());
        form.setOpaque(false);
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(0, 0, 6, 8);
        c.anchor = GridBagConstraints.WEST;
        c.gridx = 0;
        c.gridy = 0;
        form.add(label("Address"), c);
        c.gridy = 1;
        form.add(label("Name"), c);
        c.gridx = 1;
        c.gridy = 0;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(0, 0, 6, 0);
        form.add(field, c);
        c.gridy = 1;
        form.add(nameField, c);
        c.gridy = 2;
        c.fill = GridBagConstraints.NONE;
        c.anchor = GridBagConstraints.EAST;
        c.insets = new Insets(2, 0, 0, 0);
        form.add(connect, c);
        c.gridx = 0;
        c.gridwidth = 2;
        c.gridy = 3;
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        form.add(problem, c);

        JPanel content = new JPanel(new BorderLayout(0, 10));
        content.setBorder(new EmptyBorder(10, 12, 10, 12));
        content.setBackground(WorkbenchTheme.BG_ELEVATED);
        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.setOpaque(false);
        top.add(title("Servers"), BorderLayout.NORTH);
        top.add(rows, BorderLayout.CENTER);
        form.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(10, 0, 0, 0)));
        JPanel south = new JPanel(new BorderLayout(0, 10));
        south.setOpaque(false);
        south.add(bundledSection, BorderLayout.NORTH);
        south.add(security, BorderLayout.SOUTH);
        security.setForeground(WorkbenchTheme.TEXT_SECONDARY);
        security.setVisible(false);
        content.add(top, BorderLayout.NORTH);
        content.add(form, BorderLayout.CENTER);
        content.add(south, BorderLayout.SOUTH);
        popup.add(content);

        bundledFolder.setFont(WorkbenchTheme.uiRegular(11.5f));
        bundledFolder.setForeground(WorkbenchTheme.TEXT_SECONDARY);
        JButton move = new JButton("Move…");
        move.setToolTipText("Move This Computer's Server Folder…");
        move.addActionListener(e -> {
            popup.setVisible(false);
            onMoveBundledFolder.run();
        });
        JPanel folderRow = new JPanel(new BorderLayout(8, 0));
        folderRow.setOpaque(false);
        folderRow.add(bundledFolder, BorderLayout.CENTER);
        folderRow.add(move, BorderLayout.EAST);
        bundledSection.setOpaque(false);
        bundledSection.setLayout(new BorderLayout(0, 6));
        bundledSection.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(10, 0, 0, 0)));
        bundledSection.add(title("Folder"), BorderLayout.NORTH);
        bundledSection.add(folderRow, BorderLayout.CENTER);
        bundledSection.setVisible(false);
    }

    private static JLabel title(String text) {
        JLabel l = WorkbenchTheme.plainText(new JLabel(text));
        l.setFont(WorkbenchTheme.uiBold(12f));
        l.setForeground(WorkbenchTheme.TEXT_SECONDARY);
        return l;
    }

    private static JLabel label(String text) {
        JLabel l = WorkbenchTheme.plainText(new JLabel(text));
        l.setFont(WorkbenchTheme.uiRegular(12f));
        l.setForeground(WorkbenchTheme.TEXT_SECONDARY);
        return l;
    }

    /** One row a server: This Computer first, then the saved ones, newest first. The one shown is ticked. */
    private void buildRows() {
        rows.removeAll();
        rows.add(row(THIS_COMPUTER_NAME, "", Endpoint.bundled(), null));
        for (SavedServers.Saved s : saved) {
            rows.add(row(s.shown(), s.name().isEmpty() ? "" : s.address(), new Endpoint(s.host(), s.port()), s));
        }
    }

    private JComponent row(String title, String address, Endpoint target, SavedServers.Saved forgettable) {
        boolean current = target.toString().equalsIgnoreCase(endpoint);
        JButton pick = WorkbenchTheme.plainText(new JButton());
        pick.setLayout(new BorderLayout(10, 0));
        JLabel tick = WorkbenchTheme.plainText(new JLabel(current ? "✓" : " "));
        tick.setFont(WorkbenchTheme.forText(WorkbenchTheme.uiRegular(12f), "✓")); // Segoe UI has no ✓
        tick.setForeground(WorkbenchTheme.ACCENT_TEXT);
        tick.setPreferredSize(new Dimension(12, 18));
        JLabel name = WorkbenchTheme.plainText(new JLabel(title));
        name.setFont(current ? WorkbenchTheme.uiBold(12f) : WorkbenchTheme.uiRegular(12f));
        name.setForeground(WorkbenchTheme.TEXT_PRIMARY);
        JLabel where = WorkbenchTheme.plainText(new JLabel(address));
        where.setFont(WorkbenchTheme.uiRegular(11f));
        where.setForeground(WorkbenchTheme.TEXT_MUTED);
        pick.add(tick, BorderLayout.WEST);
        pick.add(name, BorderLayout.CENTER);
        pick.add(where, BorderLayout.EAST);
        pick.setContentAreaFilled(false);
        pick.setBorderPainted(false);
        pick.setFocusPainted(false);
        pick.setBorder(new EmptyBorder(3, 4, 3, 4));
        pick.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        pick.getAccessibleContext().setAccessibleName(title);
        pick.setToolTipText(address.isEmpty() ? null : address);
        pick.addActionListener(e -> {
            popup.setVisible(false);
            onConnect.accept(target, null);
        });
        JPanel row = new JPanel(new BorderLayout(6, 0));
        row.setOpaque(false);
        row.add(pick, BorderLayout.CENTER);
        if (forgettable != null) {
            JButton forget = new JButton(new DualFileCommander.CloseIcon());
            DualFileCommander.iconButton(forget, "Remove " + forgettable.shown() + " from this list", e -> {
                onForget.accept(forgettable);
                popup.setVisible(false);
            });
            row.add(forget, BorderLayout.EAST);
        } else {
            row.add(Box.createHorizontalStrut(16), BorderLayout.EAST);
        }
        return row;
    }

    /** Connect for another address; Rename when only the name of the server connected to changed. */
    private void relabel() {
        boolean same = field.getText().trim().equalsIgnoreCase(endpoint);
        boolean bundled = field.getText().trim().equalsIgnoreCase(WorkbenchToolbar.THIS_COMPUTER);
        nameField.setEnabled(!bundled);
        connect.setText(same && "Connected".equals(status) && !bundled ? "Rename" : "Connect");
        connect.setEnabled(!(same && "Connected".equals(status) && SavedServers.cleanName(nameField.getText()).equals(name)) || bundled);
    }

    /**
     * The servers used before, newest first, and where this computer's server keeps its files
     * (read each time the panel opens) and what moves that folder.
     */
    public void setSaved(List<SavedServers.Saved> servers) {
        saved = List.copyOf(servers);
    }

    public void setBundledFolder(Supplier<Path> folder, Runnable onMove) {
        bundledFolderNow = folder;
        onMoveBundledFolder = onMove;
    }

    /** Opens the panel under the chip, with the current server's address and name in the fields. */
    public void open() {
        if (!isShowing()) return;
        buildRows();
        field.setText(endpoint);
        nameField.setText(name);
        problem.setText(" ");
        relabel();
        Path folder = WorkbenchToolbar.THIS_COMPUTER.equals(endpoint) ? bundledFolderNow.get() : null;
        bundledSection.setVisible(folder != null);
        if (folder != null) {
            String abbreviated = DualFileCommander.abbreviated(folder);
            bundledFolder.setText(Breadcrumbs.middle(abbreviated, bundledFolder.getFontMetrics(bundledFolder.getFont()), 260));
            bundledFolder.setToolTipText(folder.toString());
        }
        boolean secured = securityText != null && "Connected".equals(status);
        if (secured) {
            // A wrapping text area knows its height only once it has a width (as in Dialogs.text).
            security.setText(securityText);
            security.setPreferredSize(null);
            int width = security.getPreferredSize().width;
            security.setSize(width, Short.MAX_VALUE);
            security.setPreferredSize(new Dimension(width, security.getPreferredSize().height));
        }
        security.setVisible(secured);
        popup.pack();
        // Otherwise the chip's tooltip stays on screen over its own panel on Windows.
        javax.swing.ToolTipManager tips = javax.swing.ToolTipManager.sharedInstance();
        if (tips.isEnabled()) {
            tips.setEnabled(false); // hides the one showing
            tips.setEnabled(true);
        }
        popup.show(this, 0, getHeight() + 4);
        SwingUtilities.invokeLater(() -> {
            field.requestFocusInWindow();
            field.selectAll();
        });
    }

    private void connectFromField() {
        Endpoint picked;
        try {
            picked = portus.protocol.tls.Pairing.looksLike(field.getText()) ? paired(field.getText())
                    : WorkbenchToolbar.parseEndpoint(field.getText());
        } catch (IllegalArgumentException | java.io.IOException e) {
            problem.setText(portus.protocol.Failures.describe(e));
            field.selectAll();
            field.requestFocusInWindow();
            return;
        }
        popup.setVisible(false);
        onConnect.accept(picked, picked.isBundled() ? null : SavedServers.cleanName(nameField.getText()));
    }

    /**
     * A pairing code: the key it names is trusted for its address before the first connection,
     * so nothing is asked then. A different key already trusted there is not replaced.
     */
    private static Endpoint paired(String text) throws java.io.IOException {
        portus.protocol.tls.Pairing pairing = portus.protocol.tls.Pairing.parse(text);
        var known = new portus.protocol.tls.KnownServers(portus.protocol.tls.KnownServers.defaultFile());
        if (!known.pin(pairing.host(), pairing.port(), pairing.fingerprint())) {
            throw new IllegalArgumentException(pairing.host() + ":" + pairing.port() + " is already trusted with a different key."
                    + " If its key was replaced on purpose, forget the server first.");
        }
        return new Endpoint(pairing.host(), pairing.port());
    }

    /**
     * The server being shown: its address ({@code host:port}, or "this computer"), and the name
     * the user gave it ("" for none). The chip shows the name, or the address without one.
     */
    public void setEndpoint(String endpointText, String givenName) {
        endpoint = endpointText;
        name = givenName == null ? "" : givenName;
        shown = WorkbenchToolbar.THIS_COMPUTER.equalsIgnoreCase(endpointText) ? THIS_COMPUTER_NAME
                : name.isEmpty() ? endpointText : name;
        describe();
    }

    /** True while the server shown is connected. */
    /** How the current connection is protected, or null; shown in the panel while connected. */
    public void setSecurity(String text) {
        securityText = text;
    }

    public boolean isConnected() {
        return "Connected".equals(status);
    }

    /** How the connection stands, as a word for the tooltip and a colour for the dot. */
    public void setConnectionStatus(String text, Color dotColor) {
        status = text;
        dot = dotColor;
        describe();
    }

    /** No tooltip while the panel is open: it would cover the panel. */
    @Override
    public String getToolTipText(java.awt.event.MouseEvent event) {
        return popup.isVisible() ? null : super.getToolTipText(event);
    }

    /** The panel, as it will be shown: for checking what it draws. */
    public JPopupMenu popup() {
        if (!popup.isVisible()) buildRows();
        return popup;
    }

    private void describe() {
        String where = shown.equals(endpoint) || shown.equals(THIS_COMPUTER_NAME) ? "" : " (" + endpoint + ")";
        setToolTipText(status + ": " + shown + where + ". Click to choose, add or rename a server.");
        getAccessibleContext().setAccessibleName("Server " + shown + where + ", " + status);
        revalidate();
        repaint();
    }

    @Override
    public Dimension getPreferredSize() {
        FontMetrics fm = getFontMetrics(WorkbenchTheme.uiRegular(12f));
        return new Dimension(fm.stringWidth(shown) + 44, 21);
    }

    @Override
    public Dimension getMinimumSize() {
        return getPreferredSize();
    }

    @Override
    public Dimension getMaximumSize() {
        return getPreferredSize();
    }

    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        WorkbenchTheme.enableRetinaHints(g2);
        int w = getWidth(), h = getHeight();
        g2.setColor(hovered ? WorkbenchTheme.BG_HOVER : WorkbenchTheme.BG_SUBTLE);
        g2.fill(new RoundRectangle2D.Float(0, 0, w, h, 7, 7));
        g2.setColor(WorkbenchTheme.BORDER_STRONG);
        g2.draw(new RoundRectangle2D.Float(0.5f, 0.5f, w - 1, h - 1, 7, 7));
        g2.setColor(dot);
        g2.fillOval(8, h / 2 - 3, 7, 7);
        g2.setFont(WorkbenchTheme.uiRegular(12f)); // a name, not something compared character by character
        g2.setColor(WorkbenchTheme.TEXT_PRIMARY);
        FontMetrics fm = g2.getFontMetrics();
        int ty = (h - fm.getHeight()) / 2 + fm.getAscent();
        g2.drawString(shown, 21, ty);
        // chevron
        int cx = w - 13, cy = h / 2;
        g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
        g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
        g2.draw(new java.awt.geom.Line2D.Float(cx - 3, cy - 1.5f, cx, cy + 1.5f));
        g2.draw(new java.awt.geom.Line2D.Float(cx, cy + 1.5f, cx + 3, cy - 1.5f));
        g2.dispose();
    }
}
