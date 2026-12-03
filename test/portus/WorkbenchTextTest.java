package portus;

import portus.protocol.FrameTap;
import portus.protocol.FrameType;
import portus.protocol.Messages;
import portus.workbench.protocol.FrameDissector;
import portus.workbench.model.ProtocolEvent.FileEntry;
import portus.workbench.model.DissectedFrame;
import portus.workbench.ui.Dialogs;
import portus.workbench.ui.DualFileCommander;
import portus.workbench.ui.WireInspectorDrawer;

import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.plaf.basic.BasicHTML;
import java.awt.Component;
import java.awt.Container;
import java.awt.Font;
import java.util.ArrayList;
import java.util.List;

/**
 * Swing renders any label whose text starts with {@code <html>} as markup,
 * and a file name is text chosen by whoever uploaded it or by the server listing it. An
 * {@code <img>} in such a name would make the workbench fetch a URL of the attacker's choosing.
 *
 * <p>Feeds a hostile name to every workbench view that shows file names or frame contents, then
 * requires that nothing, in the component tree or in any table cell, is rendering HTML. Needs no
 * display: the components are built but never shown.
 */
public final class WorkbenchTextTest {
    private static final String HOSTILE = "<html><img src='http://attacker.invalid/x.png'><b>report.pdf";

    /** A local folder named like {@link #HOSTILE}: Windows refuses '<' in a path, so there it is a plain one. */
    private static java.nio.file.Path localPath() {
        try {
            return java.nio.file.Path.of("/", HOSTILE);
        } catch (java.nio.file.InvalidPathException e) {
            // Not Path.of("/", ...): Windows reads "/\report.pdf" as a network path with no share.
            return java.nio.file.Path.of(System.getProperty("user.home"), "report.pdf");
        }
    }

    public static void main(String[] args) throws Exception {
        System.setProperty("java.awt.headless", "true");
        List<String> rendering = new ArrayList<>();
        // Forcing grey smoothing replaces ClearType on Windows, where text then looks thin.
        if (!portus.workbench.WorkbenchApp.textAntialiasing("Windows 11").isEmpty()) rendering.add("Windows: text smoothing is forced");
        SwingUtilities.invokeAndWait(() -> {
            DualFileCommander files = new DualFileCommander(n -> { }, n -> { }, n -> { }, () -> { });
            List<FileEntry> local = List.of(new FileEntry(HOSTILE, 1, 0, HOSTILE, HOSTILE, true, false));
            List<FileEntry> remote = List.of(new FileEntry(HOSTILE, 1, 0, HOSTILE, HOSTILE, false, true));
            files.refreshDirectories(localPath(), local, remote); // the local path is shown too
            files.updateBanner(HOSTILE, HOSTILE, false);
            files.setRemoteEndpoint(HOSTILE);
            // Share names are the server's text too, in the selector and in its list.
            files.setShares(List.of(HOSTILE, "files"), HOSTILE);
            collect("file manager", files, rendering);
            if (files.shareMenu().getComponentCount() != 2) rendering.add("share menu: the shares were not listed");
            collect("share menu", files.shareMenu(), rendering);
            // A server's name is the user's text, but may be pasted from anywhere.
            var picker = new portus.workbench.ui.ServerPicker((e, n) -> {});
            picker.setSaved(List.of(new portus.workbench.model.SavedServers.Saved("host.invalid", 3443,
                    portus.workbench.model.SavedServers.cleanName(HOSTILE))));
            picker.setEndpoint("host.invalid:3443", portus.workbench.model.SavedServers.cleanName(HOSTILE));
            collect("server chip", picker, rendering);
            collect("server panel", picker.popup(), rendering);
            // The transfers waiting: names from the server (downloads) or the disk (uploads).
            files.setTransferQueue(List.of(
                    new portus.workbench.model.ProtocolEvent.QueuedTransfer(1, portus.workbench.model.Operation.DOWNLOAD, HOSTILE, true),
                    new portus.workbench.model.ProtocolEvent.QueuedTransfer(2, portus.workbench.model.Operation.UPLOAD, HOSTILE, false)));
            collect("file manager, transfers queued", files, rendering);
            collect("transfer queue", files.transferQueueMenu(), rendering);

            // The questions the workbench asks: each shows a name, a host, a path or a server's
            // answer, and each is checked as it will be shown.
            collect("replace on server", Dialogs.replaceMessage(HOSTILE, true), rendering);
            collect("replace locally", Dialogs.replaceMessage(HOSTILE, false), rendering);
            collect("delete", Dialogs.deleteMessage(HOSTILE, HOSTILE), rendering);
            collect("rename", Dialogs.renameMessage(HOSTILE), rendering);
            collect("delete folder", Dialogs.deleteFolderMessage(HOSTILE, 3, 1, 1_000, HOSTILE), rendering);
            collect("move server folder", Dialogs.moveServerFolderMessage(HOSTILE, HOSTILE), rendering);
            collect("wrong key file", Dialogs.wrongKeyFileMessage(HOSTILE), rendering);
            collect("delete several", Dialogs.deleteItemsMessage(List.of(HOSTILE, HOSTILE, HOSTILE), true, 3, 1, 1_000, HOSTILE), rendering);
            collect("delete local", Dialogs.deleteLocalMessage(List.of(HOSTILE), true, false, HOSTILE), rendering);
            collect("move to trash", Dialogs.deleteLocalMessage(List.of(HOSTILE, HOSTILE), true, true, HOSTILE), rendering);
            collect("passphrase", Dialogs.passphraseMessage(localPath()), rendering);
            collect("first contact", Dialogs.firstContactMessage(HOSTILE, 3443, HOSTILE), rendering);
            collect("key changed", Dialogs.keyChangedMessage(HOSTILE), rendering);

            // Settings: a shared folder is named after its folder on disk, and its
            // path is shown; a device's name comes from a pasted line.
            collect("no key", Dialogs.noKeyMessage(HOSTILE), rendering);
            collect("add device", Dialogs.deviceLineMessage(), rendering);
            collect("port taken", Dialogs.portTakenMessage(3443, 3444), rendering);
            collect("key changed", Dialogs.keyChangedMessage(Dialogs.keyChangedText(HOSTILE, "SHA256:a", "SHA256:b")), rendering);
            collect("replace server key", Dialogs.replaceServerKeyMessage(), rendering);
            collect("settings", settingsPanel(), rendering);

            WireInspectorDrawer inspector = new WireInspectorDrawer();
            // The requests a client sends, each naming a share and a file the user typed or the
            // server listed.
            List<DissectedFrame> frames = List.of(
                    sent(FrameType.DELETE, new Messages.Delete(HOSTILE, HOSTILE).encode()),
                    sent(FrameType.RENAME, new Messages.Rename(HOSTILE, HOSTILE, HOSTILE, 0).encode()),
                    sent(FrameType.DOWNLOAD, new Messages.Download(HOSTILE, HOSTILE, 0).encode()),
                    sent(FrameType.UPLOAD, new Messages.Upload(HOSTILE, HOSTILE, 1, 0).encode()));
            inspector.setFrames(frames, 0, 0);
            inspector.setServerEndpoint(HOSTILE);
            collect("inspector", inspector, rendering);

            // The replies it receives: a name in one is the server's text.
            WireInspectorDrawer replies = new WireInspectorDrawer();
            List<DissectedFrame> listed = List.of(listPage(HOSTILE), listPage(STEERING));
            replies.setFrames(listed, 0, 0);
            collect("inspector, listings", replies, rendering);
            // Characters that act on a display (a line break, an escape, a direction override)
            // are shown as what they are, in the summary and in every field.
            for (DissectedFrame.FrameSegment segment : listed.get(1).segments()) {
                if (steers(segment.decodedValue())) rendering.add("a steering character in field " + segment.label());
            }
            if (steers(listed.get(1).summary())) rendering.add("a steering character in a frame's summary");
        });

        boolean ok = rendering.isEmpty();
        System.out.printf("  %-52s %s%n", "noWorkbenchViewRendersANameAsHtml",
                ok ? "pass" : "FAIL  rendered as HTML, or with a character its font lacks: " + rendering);
        List<String> titles = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> titles.addAll(theAppsNameIsShownOnce()));
        boolean once = titles.isEmpty();
        System.out.printf("  %-52s %s%n", "theAppsNameIsShownOnce", once ? "pass" : "FAIL  " + titles);
        List<String> cut = new ArrayList<>();
        SwingUtilities.invokeAndWait(() -> cut.addAll(settingsFitTheSmallestWindow()));
        boolean fits = cut.isEmpty();
        System.out.printf("  %-52s %s%n", "settingsFitTheSmallestWindow", fits ? "pass" : "FAIL  cut off or hidden: " + cut);
        int failed = (ok ? 0 : 1) + (once ? 0 : 1) + (fits ? 0 : 1);
        System.out.printf("%n%d passed, %d failed, 0 skipped%n", 3 - failed, failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    /**
     * On macOS the bar above the panes is the title bar and carries the name. On Windows and
     * Linux the system's title bar carries it, so the bar has no name and is shown only while
     * there is a sharing status to show.
     */
    private static List<String> theAppsNameIsShownOnce() {
        List<String> problems = new ArrayList<>();
        var mac = new portus.workbench.ui.WorkbenchToolbar(true);
        if (!mac.isVisible() || !texts(mac).contains("Portus")) problems.add("macOS: the title bar has no name");
        var other = new portus.workbench.ui.WorkbenchToolbar(false);
        if (texts(other).contains("Portus")) problems.add("Windows and Linux: the name is shown a second time");
        if (other.isVisible()) problems.add("Windows and Linux: an empty bar is shown");
        other.setSharingStatus("Sharing · 1 device connected", () -> { });
        if (!other.isVisible()) problems.add("Windows and Linux: the sharing status is hidden");
        other.setSharingStatus("", null);
        if (other.isVisible()) problems.add("Windows and Linux: the bar stays after sharing is turned off");
        return problems;
    }

    /**
     * At the Settings window's smallest size, every label, button and choice in both tabs is
     * shown whole. A row too narrow for its controls wraps the extra ones out of sight, so one
     * choice simply disappears ("Only this computer" did).
     */
    private static List<String> settingsFitTheSmallestWindow() {
        List<String> problems = new ArrayList<>();
        try {
            java.nio.file.Path root = java.nio.file.Files.createTempDirectory("portus-fit");
            var settings = portus.workbench.model.SharingSettings.load(root.resolve("sharing"),
                    java.nio.file.Files.createDirectories(root.resolve("files")));
            var panel = new portus.workbench.ui.SettingsPanel(new portus.workbench.ui.SettingsWindow.Sharing() {
                public portus.workbench.model.SharingSettings settings() { return settings; }
                public boolean on() { return false; }
                public void turn(boolean on) { }
                public void reach(boolean homeNetwork) { }
                public String edit(portus.workbench.ui.SettingsWindow.Edit edit) { return null; }
                public String address() { return null; }
                public String serverFingerprint() { return null; }
                public java.util.Set<String> connected() { return java.util.Set.of(); }
                public void replaceServerKey() { }
            }, new portus.workbench.ui.SettingsWindow.Keys() {
                public java.nio.file.Path file() { return null; }
                public String line() { return null; }
                public void make() { }
                public void choose() { }
            });
            panel.refresh();
            javax.swing.JTabbedPane tabs = (javax.swing.JTabbedPane) panel.getComponent(0);
            // The window's minimum size, less a generous allowance for its frame and title bar.
            panel.setSize(600 - 20, 480 - 60);
            for (int tab = 0; tab < tabs.getTabCount(); tab++) {
                tabs.setSelectedIndex(tab);
                layOut(panel); // validate() needs a window on screen; this needs none
                whole((Container) tabs.getComponentAt(tab), tabs.getTitleAt(tab), problems);
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return problems;
    }

    private static void layOut(Container container) {
        container.doLayout();
        for (Component child : container.getComponents()) {
            if (child instanceof Container inner) layOut(inner);
        }
    }

    private static void whole(Container container, String where, List<String> problems) {
        for (Component child : container.getComponents()) {
            if (!child.isVisible()) continue;
            String text = child instanceof AbstractButton b ? b.getText() : child instanceof JLabel l ? l.getText() : null;
            if (text != null && !text.isBlank()) {
                java.awt.Dimension wanted = child.getPreferredSize();
                boolean inside = child.getX() >= 0 && child.getY() >= 0
                        && child.getX() + child.getWidth() <= container.getWidth()
                        && child.getY() + child.getHeight() <= container.getHeight();
                if (child.getWidth() < wanted.width || child.getHeight() < wanted.height || !inside) {
                    problems.add(where + ": \"" + text + "\"");
                }
            }
            if (child instanceof Container inner && !(child instanceof JTable)) whole(inner, where, problems);
        }
    }

    private static List<String> texts(Container container) {
        List<String> found = new ArrayList<>();
        for (Component child : container.getComponents()) {
            if (child instanceof JLabel label && label.getText() != null) found.add(label.getText());
            if (child instanceof Container inner) found.addAll(texts(inner));
        }
        return found;
    }

    /** Settings with a folder named like {@link #HOSTILE} (as far as the disk allows) and a device. */
    private static Component settingsPanel() {
        try {
            java.nio.file.Path root = java.nio.file.Files.createTempDirectory("portus-text");
            java.nio.file.Path first = java.nio.file.Files.createDirectories(root.resolve("files"));
            java.nio.file.Path hostile;
            try {
                hostile = java.nio.file.Files.createDirectories(root.resolve("<html><img src=x><b>Photos"));
            } catch (java.io.IOException | java.nio.file.InvalidPathException e) {
                hostile = java.nio.file.Files.createDirectories(root.resolve("Photos")); // Windows refuses '<'
            }
            portus.workbench.model.SharingSettings settings = portus.workbench.model.SharingSettings.load(root.resolve("sharing"), first);
            settings.addFolder(hostile);
            settings.addDevice("SHA256:Zx0tq6l2Q2kGv7cP0n8Yp1wR5mJ3hX9bT4sD6fA2eKc " + HOSTILE);
            portus.workbench.ui.SettingsPanel panel = new portus.workbench.ui.SettingsPanel(new portus.workbench.ui.SettingsWindow.Sharing() {
                public portus.workbench.model.SharingSettings settings() { return settings; }
                public boolean on() { return true; }
                public void turn(boolean on) { }
                public void reach(boolean homeNetwork) { }
                public String edit(portus.workbench.ui.SettingsWindow.Edit edit) { return HOSTILE; }
                public String address() { return HOSTILE; }
                public String serverFingerprint() { return HOSTILE; }
                public java.util.Set<String> connected() { return java.util.Set.of(HOSTILE); }
                public void replaceServerKey() { }
            }, new portus.workbench.ui.SettingsWindow.Keys() {
                public java.nio.file.Path file() { return localPath(); }
                public String line() { return HOSTILE; }
                public void make() { }
                public void choose() { }
            });
            panel.refresh();
            panel.showProblem(HOSTILE);
            return panel;
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static final String STEERING = "invoice\u202Efdp.exe\n\u001B[2Jx";

    private static boolean steers(String text) {
        return text.chars().anyMatch(c -> c < 0x20 || c == 0x7F || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069));
    }

    /** A request as the client sends it, dissected as the engine would. */
    private static DissectedFrame sent(FrameType type, byte[] payload) {
        return FrameDissector.dissect(1, FrameTap.Direction.SENT, type, payload.length, payload);
    }

    /** A LIST_PAGE frame of one file with this name, dissected as the engine would. */
    private static DissectedFrame listPage(String name) {
        byte[] utf8 = name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        java.nio.ByteBuffer payload = java.nio.ByteBuffer.allocate(3 + 2 + utf8.length + 16);
        payload.put((byte) 0).putShort((short) 1).putShort((short) utf8.length).put(utf8).putLong(1).putLong(0);
        return FrameDissector.dissect(1, FrameTap.Direction.RECEIVED, FrameType.LIST_PAGE, payload.capacity(), payload.array());
    }

    /** Every component under {@code root}, and every cell of every table, that is rendering HTML. */
    private static void collect(String where, Component root, List<String> rendering) {
        if (root instanceof JComponent c && c.getClientProperty(BasicHTML.propertyKey) != null) {
            rendering.add(where + ": " + c.getClass().getSimpleName());
        }
        // Every text can be drawn in its own font: Segoe UI has no ✓, and Windows draws a box
        // for a character its font lacks.
        String text = root instanceof JLabel l ? l.getText() : root instanceof AbstractButton b ? b.getText() : null;
        Font font = root.getFont();
        if (text != null && font != null) {
            int at = font.canDisplayUpTo(text);
            if (at >= 0) {
                rendering.add(where + ": " + font.getFontName() + " has no " + String.format("U+%04X", text.codePointAt(at))
                        + " (in \"" + text + "\")");
            }
        }
        if (root instanceof JTable table) {
            for (int col = 0; col < table.getColumnCount(); col++) {
                var header = table.getTableHeader();
                if (header == null) break;
                var renderer = table.getColumnModel().getColumn(col).getHeaderRenderer();
                if (renderer == null) renderer = header.getDefaultRenderer();
                Component cell = renderer.getTableCellRendererComponent(table, table.getColumnName(col), false, false, -1, col);
                if (cell instanceof JComponent c && c.getClientProperty(BasicHTML.propertyKey) != null) {
                    rendering.add(where + ": column heading " + col);
                }
            }
            for (int row = 0; row < table.getRowCount(); row++) {
                for (int col = 0; col < table.getColumnCount(); col++) {
                    Component cell = table.prepareRenderer(table.getCellRenderer(row, col), row, col);
                    if (cell instanceof JComponent c && c.getClientProperty(BasicHTML.propertyKey) != null) {
                        rendering.add(where + ": table cell (" + row + "," + col + ")");
                    }
                }
            }
        }
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) collect(where, child, rendering);
        }
    }
}
