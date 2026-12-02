package portus.workbench.ui;


import javax.swing.*;
import java.awt.*;
import java.util.Locale;

/**
 * The bar above the panes, with what This Computer is sharing. On macOS it is also the window's
 * title bar: room for the traffic lights, and the app's name. Windows and Linux have a title bar
 * of their own with the name, so there the bar shows only while sharing is on. Everything else
 * lives with the pane it belongs to: the server in the right pane's path bar
 * ({@link ServerPicker}), Upload and Download between the panes, Refresh in each pane.
 * Also where an {@link Endpoint} is defined and parsed.
 */
public final class WorkbenchToolbar extends JPanel {
    public static final int TOOLBAR_HEIGHT = 38;

    /** What the server picker shows, and takes, for the server the workbench starts itself. */
    public static final String THIS_COMPUTER = "this computer";
    /** The port assumed for another server when none is typed. */
    public static final int DEFAULT_PORT = 3443;

    /**
     * Where the app should connect: {@code host} plus {@code port}, or {@link #bundled()} for
     * the server the workbench starts itself, which has no address a user could type.
     */
    public record Endpoint(String host, int port) {
        public static Endpoint bundled() {
            return new Endpoint(THIS_COMPUTER, 0);
        }

        public boolean isBundled() {
            return port == 0;
        }

        @Override
        public String toString() {
            return isBundled() ? THIS_COMPUTER : host + ":" + port;
        }
    }

    private boolean paintOffscreenTrafficLights = false;
    private final boolean titleBar;

    public WorkbenchToolbar() {
        this(System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("mac"));
    }

    /** @param titleBar whether this bar is the window's title bar, as on macOS */
    public WorkbenchToolbar(boolean titleBar) {
        this.titleBar = titleBar;
        setLayout(new BorderLayout());
        setBackground(WorkbenchTheme.BG_TOOLBAR);
        setPreferredSize(new Dimension(1280, TOOLBAR_HEIGHT));
        setMinimumSize(new Dimension(640, TOOLBAR_HEIGHT));
        if (titleBar) {
            JLabel title = WorkbenchTheme.plainText(new JLabel("Portus", SwingConstants.CENTER));
            title.setFont(WorkbenchTheme.uiBold(13.0f));
            title.setForeground(WorkbenchTheme.TEXT_SECONDARY);
            add(title, BorderLayout.CENTER);
            // Keeps the title centred in the window, whatever the status's width.
            add(balance, BorderLayout.WEST);
        }
        setVisible(titleBar);
        status.setFont(WorkbenchTheme.uiRegular(12.0f));
        status.setForeground(WorkbenchTheme.SUCCESS_TEXT);
        status.setBorder(BorderFactory.createEmptyBorder(0, 12, 0, 14));
        status.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        status.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                if (onStatus != null) onStatus.run();
            }
        });
        add(status, BorderLayout.EAST);
    }

    private final JLabel status = WorkbenchTheme.plainText(new JLabel());
    private final JComponent balance = new JComponent() {
        @Override
        public Dimension getPreferredSize() {
            return new Dimension(status.getPreferredSize().width, 1);
        }
    };
    private Runnable onStatus;

    /**
     * What This Computer is sharing, on the right of the title bar: "Sharing · 1 device
     * connected · 192.168.4.34:3443", or nothing while sharing is off. Clicking it opens Settings.
     */
    public void setSharingStatus(String text, Runnable onClick) {
        onStatus = onClick;
        status.setText(text == null ? "" : text);
        status.setToolTipText(text == null || text.isEmpty() ? null : "Settings, Sharing");
        if (!titleBar) setVisible(!status.getText().isEmpty());
        if (getParent() != null) getParent().revalidate();
        revalidate();
        repaint();
    }

    /**
     * "host", "host:port" or "host : port" to an {@link Endpoint}, using the standard port when
     * none is given. Throws {@link IllegalArgumentException} with something worth showing.
     */
    public static Endpoint parseEndpoint(String text) {
        String trimmed = text == null ? "" : text.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Enter a host name or IP address");
        }
        if (trimmed.equalsIgnoreCase(THIS_COMPUTER)) return Endpoint.bundled();
        String host = trimmed;
        int port = DEFAULT_PORT;
        int colon = trimmed.lastIndexOf(':');
        if (colon >= 0) {
            host = trimmed.substring(0, colon).trim();
            String portText = trimmed.substring(colon + 1).trim();
            if (host.isEmpty()) {
                throw new IllegalArgumentException("Enter a host name before the \":\"");
            }
            try {
                port = Integer.parseInt(portText);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Port must be a number, got \"" + portText + "\"");
            }
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535");
        }
        return new Endpoint(host, port);
    }

    public void setPaintOffscreenTrafficLights(boolean enabled) {
        this.paintOffscreenTrafficLights = enabled;
        repaint();
    }

    @Override
    protected void paintComponent(Graphics g) {
        super.paintComponent(g);
        Graphics2D g2 = (Graphics2D) g.create();
        WorkbenchTheme.enableRetinaHints(g2);

        g2.setColor(WorkbenchTheme.BORDER_SUBTLE);
        g2.drawLine(0, getHeight() - 1, getWidth(), getHeight() - 1);

        if (paintOffscreenTrafficLights) {
            int y = (getHeight() - 12) / 2;
            g2.setColor(WorkbenchTheme.MAC_CLOSE);
            g2.fillOval(20, y, 12, 12);
            g2.setColor(WorkbenchTheme.MAC_MINIMIZE);
            g2.fillOval(40, y, 12, 12);
            g2.setColor(WorkbenchTheme.MAC_ZOOM);
            g2.fillOval(60, y, 12, 12);
        }

        g2.dispose();
    }
}
