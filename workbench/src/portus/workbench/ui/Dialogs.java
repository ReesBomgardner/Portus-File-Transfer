package portus.workbench.ui;

import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.GridLayout;
import java.nio.file.Path;
import portus.protocol.Names;

/**
 * The questions the workbench asks: whether to replace a file, the passphrase of a key, whether
 * to trust a server seen for the first time, and the notice that a server's key has changed.
 *
 * <p>Every text here can hold something chosen by someone else: a file name from a server's
 * listing, a host name, a path. Each is shown in a text area, which draws its text as written
 * and never as markup. Each message is built by a method of its own so that it can be checked
 * without a window ({@code WorkbenchTextTest}).
 */
public final class Dialogs {
    private Dialogs() {
    }

    /** A message drawn literally, wrapped to the dialog. */
    static JTextArea text(String message) {
        return text(message, UIManager.getFont("Label.font"), 44);
    }

    static JTextArea text(String message, java.awt.Font font, int columns) {
        JTextArea area = new JTextArea(message);
        area.setEditable(false);
        area.setFocusable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setColumns(columns);
        area.setFont(font);
        area.setBorder(null);
        // A wrapping text area does not know its height until it has a width, and a dialog
        // asks for the height first: it would be cut off after its first lines. Given the
        // width it will have, it can say how tall it is.
        int width = area.getPreferredSize().width;
        area.setSize(width, Short.MAX_VALUE);
        area.setPreferredSize(new java.awt.Dimension(width, area.getPreferredSize().height));
        return area;
    }

    /** A dialog gives the keyboard to its default button; a field to type in should have it instead. */
    private static <T extends JComponent> T focusedWhenShown(T field) {
        field.addAncestorListener(new javax.swing.event.AncestorListener() {
            @Override
            public void ancestorAdded(javax.swing.event.AncestorEvent event) {
                javax.swing.SwingUtilities.invokeLater(field::requestFocusInWindow);
            }

            @Override
            public void ancestorRemoved(javax.swing.event.AncestorEvent event) {
            }

            @Override
            public void ancestorMoved(javax.swing.event.AncestorEvent event) {
            }
        });
        return field;
    }

    // ------------------------------------------------------------------ replacing a file

    public static JComponent replaceMessage(String filename, boolean onServer) {
        return text(onServer
                ? "\"" + filename + "\" already exists on the server."
                : "\"" + filename + "\" already exists in the local folder.");
    }

    /** True only if the user chose to replace. Closing the dialog is a no. */
    public static boolean confirmReplace(Component parent, String filename, boolean onServer) {
        Object[] options = {"Replace", "Cancel"};
        return JOptionPane.showOptionDialog(parent, replaceMessage(filename, onServer), "Replace File",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    public static JComponent deleteMessage(String filename, String where) {
        return text("Delete \"" + filename + "\" from " + where + "?\nThis can't be undone.");
    }

    public static boolean confirmDelete(Component parent, String filename, String where) {
        Object[] options = {"Delete", "Cancel"};
        return JOptionPane.showOptionDialog(parent, deleteMessage(filename, where), "Delete File",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    /** The items a question is about: "a", "a" and "b", or "a", "b" and 3 more. */
    static String named(java.util.List<String> names) {
        java.util.List<String> quoted = names.stream().map(n -> "\"" + n + "\"").toList();
        if (quoted.size() == 1) return quoted.get(0);
        if (quoted.size() == 2) return quoted.get(0) + " and " + quoted.get(1);
        if (quoted.size() == 3) return quoted.get(0) + ", " + quoted.get(1) + " and " + quoted.get(2);
        return quoted.get(0) + ", " + quoted.get(1) + " and " + (quoted.size() - 2) + " more";
    }

    /**
     * The question before several items go from a server. With folders among them, what those
     * hold (counted just before) is said; {@code files} is then at least the files selected.
     */
    public static JComponent deleteItemsMessage(java.util.List<String> names, boolean folders, long files, long inFolders, long bytes, String where) {
        String inside = !folders ? ""
                : "\nWith the folders, " + count(files, "file") + (inFolders > 0 ? " in " + count(inFolders, "folder") : "")
                + " (" + portus.workbench.model.ByteSizes.format(bytes) + ") will be deleted.";
        return text("Delete " + named(names) + " from " + where + "?" + inside + "\nThis can't be undone.");
    }

    public static boolean confirmDeleteItems(Component parent, java.util.List<String> names, boolean folders, long files, long inFolders, long bytes, String where) {
        Object[] options = {"Delete", "Cancel"};
        return JOptionPane.showOptionDialog(parent, deleteItemsMessage(names, folders, files, inFolders, bytes, where), "Delete",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    /**
     * The question before local items go: to the Trash where there is one, deleted for good
     * where there is none. Finder moves to the Trash without asking; here a stray ⌘⌫ meant for
     * the server pane must not lose local files, so it asks.
     */
    public static JComponent deleteLocalMessage(java.util.List<String> names, boolean folders, boolean trash, String where) {
        if (trash) return text("Move " + named(names) + " to the Trash?");
        return text("Delete " + named(names) + " from " + where + "?"
                + (folders ? "\nFolders are deleted with everything in them." : "") + "\nThis can't be undone.");
    }

    public static boolean confirmDeleteLocal(Component parent, java.util.List<String> names, boolean folders, boolean trash, String where) {
        Object[] options = {trash ? "Move to Trash" : "Delete", "Cancel"};
        return JOptionPane.showOptionDialog(parent, deleteLocalMessage(names, folders, trash, where), trash ? "Move to Trash" : "Delete",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, trash ? options[0] : options[1]) == 0;
    }

    /** The question before a folder goes with everything in it: what it holds, counted just before. */
    public static JComponent deleteFolderMessage(String folder, long files, long folders, long bytes, String where) {
        String inside = files == 0 && folders == 0 ? "It is empty."
                : "It holds " + count(files, "file") + (folders > 0 ? " in " + count(folders + 1, "folder") : "")
                + " (" + portus.workbench.model.ByteSizes.format(bytes) + "), all of which will be deleted.";
        return text("Delete the folder \"" + folder + "\" from " + where + "?\n" + inside + "\nThis can't be undone.");
    }

    private static String count(long n, String noun) {
        return String.format(java.util.Locale.ROOT, "%,d %s%s", n, noun, n == 1 ? "" : "s");
    }

    public static boolean confirmDeleteFolder(Component parent, String folder, long files, long folders, long bytes, String where) {
        Object[] options = {"Delete", "Cancel"};
        return JOptionPane.showOptionDialog(parent, deleteFolderMessage(folder, files, folders, bytes, where), "Delete Folder",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    public static JComponent moveServerFolderMessage(String from, String to) {
        return text("Move the files of this computer's server from\n" + from + "\nto\n" + to + "?\n"
                + "The server stops while they move. Other servers are not affected.");
    }

    public static boolean confirmMoveServerFolder(Component parent, Path from, Path to) {
        Object[] options = {"Move", "Cancel"};
        return JOptionPane.showOptionDialog(parent, moveServerFolderMessage(from.toString(), to.toString()), "Move Server Folder",
                JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null, options, options[0]) == 0;
    }

    /** The name for a new folder, here or on the server, or null if the user cancelled. */
    public static String askFolderName(Component parent) {
        javax.swing.JTextField field = focusedWhenShown(new javax.swing.JTextField("untitled folder", 30));
        field.selectAll();
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(text("Name of the new folder:"), BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int choice = JOptionPane.showConfirmDialog(parent, panel, "New Folder", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return choice == JOptionPane.OK_OPTION ? field.getText() : null;
    }

    /** Reads the folders inside a folder of the share; may block and may fail. */
    public interface FolderLister {
        java.util.List<String> folders(String path) throws java.io.IOException;
    }

    /**
     * A folder of the share to move {@code moving} (paths) into, or null if the user cancelled.
     * It opens in {@code start}; double-clicking a folder opens it and "/" goes up. The folders
     * being moved are not offered as places to go: a folder can't go into itself.
     */
    public static String chooseServerFolder(Component parent, String share, String start, java.util.List<String> moving, FolderLister lister) {
        String title = moving.size() == 1 ? "Move \"" + Names.lastSegment(moving.get(0)) + "\" To" : "Move " + moving.size() + " Items To";
        javax.swing.JDialog dialog = new javax.swing.JDialog(frameOf(parent), title, true);
        javax.swing.DefaultListModel<String> model = new javax.swing.DefaultListModel<>();
        javax.swing.JList<String> list = new javax.swing.JList<>(model);
        list.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        javax.swing.JLabel where = new javax.swing.JLabel();
        javax.swing.JButton up = new javax.swing.JButton("/");
        up.setToolTipText("Enclosing Folder");
        javax.swing.JButton move = new javax.swing.JButton("Move Here");
        javax.swing.JButton cancel = new javax.swing.JButton("Cancel");
        String[] at = {start};
        String[] chosen = {null};

        Runnable[] load = new Runnable[1];
        load[0] = () -> {
            String path = at[0];
            where.setText("/  " + share + (path.isEmpty() ? "" : "  /  " + path.replace("/", "  /  ")));
            up.setEnabled(!path.isEmpty());
            move.setEnabled(moving.stream().anyMatch(m -> !path.equals(Names.parentPath(m)))
                    && moving.stream().noneMatch(m -> path.equals(m) || Names.isWithin(path, m)));
            model.clear();
            Thread.ofVirtual().start(() -> {
                java.util.List<String> folders;
                String failure = null;
                try {
                    folders = lister.folders(path);
                } catch (java.io.IOException | RuntimeException e) {
                    folders = java.util.List.of();
                    failure = portus.protocol.Failures.describe(e);
                }
                java.util.List<String> shown = folders.stream().filter(name -> !moving.contains(Names.join(path, name))).toList();
                String why = failure;
                javax.swing.SwingUtilities.invokeLater(() -> {
                    if (!at[0].equals(path)) return; // another folder was opened meanwhile
                    shown.forEach(model::addElement);
                    if (why != null) where.setText("Couldn't list this folder: " + why);
                });
            });
        };
        list.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                String name = list.getSelectedValue();
                if (e.getClickCount() == 2 && name != null) {
                    at[0] = Names.join(at[0], name);
                    load[0].run();
                }
            }
        });
        up.addActionListener(e -> {
            at[0] = Names.parentPath(at[0]);
            load[0].run();
        });
        move.addActionListener(e -> {
            chosen[0] = at[0];
            dialog.dispose();
        });
        cancel.addActionListener(e -> dialog.dispose());

        JPanel top = new JPanel(new BorderLayout(8, 0));
        top.add(up, BorderLayout.WEST);
        top.add(where, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.RIGHT, 8, 0));
        buttons.add(cancel);
        buttons.add(move);
        JPanel content = new JPanel(new BorderLayout(0, 10));
        content.setBorder(javax.swing.BorderFactory.createEmptyBorder(14, 14, 14, 14));
        content.add(top, BorderLayout.NORTH);
        content.add(new javax.swing.JScrollPane(list), BorderLayout.CENTER);
        content.add(buttons, BorderLayout.SOUTH);
        dialog.setContentPane(content);
        dialog.getRootPane().setDefaultButton(move);
        dialog.setSize(460, 360);
        dialog.setLocationRelativeTo(parent);
        load[0].run();
        dialog.setVisible(true);
        return chosen[0];
    }

    public static JComponent renameMessage(String filename) {
        return text("New name for \"" + filename + "\":");
    }

    /** The name typed, or null if the user cancelled. */
    public static String askNewName(Component parent, String filename) {
        javax.swing.JTextField field = focusedWhenShown(new javax.swing.JTextField(filename, 30));
        field.selectAll();
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(renameMessage(filename), BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int choice = JOptionPane.showConfirmDialog(parent, panel, "Rename", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return choice == JOptionPane.OK_OPTION ? field.getText() : null;
    }

    // ------------------------------------------------------------------ local files and folders

    private static boolean onMac() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("mac");
    }

    /**
     * A folder to show in the local pane, or null if the user cancelled. Starts in {@code start}
     * when it exists. On macOS this is the system's own Finder sheet.
     */
    public static Path chooseFolder(Component parent, Path start) {
        if (onMac()) {
            String before = System.getProperty("apple.awt.fileDialogForDirectories");
            System.setProperty("apple.awt.fileDialogForDirectories", "true");
            try {
                java.awt.FileDialog dialog = new java.awt.FileDialog(frameOf(parent), "Open Folder", java.awt.FileDialog.LOAD);
                if (start != null) dialog.setDirectory(start.toString());
                dialog.setVisible(true);
                return dialog.getFile() == null ? null : Path.of(dialog.getDirectory(), dialog.getFile());
            } finally {
                if (before == null) System.clearProperty("apple.awt.fileDialogForDirectories");
                else System.setProperty("apple.awt.fileDialogForDirectories", before);
            }
        }
        JFileChooser chooser = new JFileChooser(start == null ? null : start.toFile());
        chooser.setDialogTitle("Open Folder");
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setApproveButtonText("Open");
        return chooser.showOpenDialog(parent) == JFileChooser.APPROVE_OPTION ? chooser.getSelectedFile().toPath() : null;
    }

    /** Files to upload, from anywhere; empty if the user cancelled. */
    public static java.util.List<Path> chooseFilesToUpload(Component parent, Path start) {
        if (onMac()) {
            java.awt.FileDialog dialog = new java.awt.FileDialog(frameOf(parent), "Upload Files", java.awt.FileDialog.LOAD);
            dialog.setMultipleMode(true);
            if (start != null) dialog.setDirectory(start.toString());
            dialog.setVisible(true);
            return java.util.Arrays.stream(dialog.getFiles()).map(java.io.File::toPath).toList();
        }
        JFileChooser chooser = new JFileChooser(start == null ? null : start.toFile());
        chooser.setDialogTitle("Upload Files");
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        chooser.setMultiSelectionEnabled(true);
        chooser.setApproveButtonText("Upload");
        if (chooser.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return java.util.List.of();
        return java.util.Arrays.stream(chooser.getSelectedFiles()).map(java.io.File::toPath).toList();
    }

    private static java.awt.Frame frameOf(Component parent) {
        java.awt.Window window = parent == null ? null : javax.swing.SwingUtilities.getWindowAncestor(parent);
        if (parent instanceof java.awt.Frame f) return f;
        return window instanceof java.awt.Frame f ? f : null;
    }

    // ------------------------------------------------------------------ this client's key

    /**
     * Your key file to connect with (the .p12 file keygen made), or null if the user cancelled.
     * It opens where {@code current} is, if given. Only .p12 files are offered unless the user
     * asks for all files.
     */
    public static Path chooseKeyFile(Component parent, Path current) {
        JFileChooser chooser = new JFileChooser(current == null || current.getParent() == null ? null : current.getParent().toFile());
        chooser.setDialogTitle("Choose Your Key (.p12)");
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        javax.swing.filechooser.FileNameExtensionFilter keys = new javax.swing.filechooser.FileNameExtensionFilter("Keys made by keygen (.p12)", "p12");
        chooser.addChoosableFileFilter(keys);
        chooser.setFileFilter(keys);
        return chooser.showOpenDialog(parent) == JFileChooser.APPROVE_OPTION ? chooser.getSelectedFile().toPath() : null;
    }

    /** Why the file chosen as the key can't be used: said at once, in a window, so it can't be missed. */
    public static void showWrongKeyFile(Component parent, String why) {
        JOptionPane.showMessageDialog(parent, wrongKeyFileMessage(why), "Not a Key File", JOptionPane.WARNING_MESSAGE);
    }

    public static JComponent wrongKeyFileMessage(String why) {
        return text(why);
    }

    public static JComponent passphraseMessage(Path keyFile) {
        return text("Passphrase for " + keyFile + ":");
    }

    /** The passphrase typed, or null if the user cancelled. The caller clears it after use. */
    public static char[] askPassphrase(Component parent, Path keyFile) {
        JPasswordField field = focusedWhenShown(new JPasswordField(30));
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(passphraseMessage(keyFile), BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int choice = JOptionPane.showConfirmDialog(parent, panel, "Unlock Key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return choice == JOptionPane.OK_OPTION ? field.getPassword() : null;
    }

    /** As above, with a message of the caller's: for the server key, which is not a file the user chose. */
    public static char[] askPassphrase(Component parent, JComponent message, String title) {
        JPasswordField field = focusedWhenShown(new JPasswordField(30));
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(message, BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int choice = JOptionPane.showConfirmDialog(parent, panel, title, JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return choice == JOptionPane.OK_OPTION ? field.getPassword() : null;
    }

    // ------------------------------------------------------------------ the server's key

    public static JComponent firstContactMessage(String host, int port, String fingerprint) {
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(text("First connection to " + host + ":" + port + ". Its key:"), BorderLayout.NORTH);
        JTextArea key = text(fingerprint, WorkbenchTheme.monoRegular(12.0f), 52);
        key.setFocusable(true); // so it can be selected and copied for comparing
        panel.add(key, BorderLayout.CENTER);
        panel.add(text("Compare it with the fingerprint the server printed when it started."), BorderLayout.SOUTH);
        return panel;
    }

    /** True only if the user chose to trust the key. Closing the dialog, or Cancel, is a no. */
    public static boolean confirmFirstContact(Component parent, String host, int port, String fingerprint) {
        Object[] options = {"Trust This Key", "Cancel"};
        return JOptionPane.showOptionDialog(parent, firstContactMessage(host, port, fingerprint), "Unknown Server",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    public static JComponent keyChangedMessage(String explanation) {
        return text(explanation, WorkbenchTheme.monoRegular(11.5f), 84);
    }

    /** There is nothing to choose: a changed key ends the connection (ADR-0002). */
    public static void showKeyChanged(Component parent, String explanation) {
        JOptionPane.showMessageDialog(parent, keyChangedMessage(explanation), "Server Key Changed", JOptionPane.ERROR_MESSAGE);
    }

    /** For a failure that is too long for the status bar. */
    public static void showFailure(Component parent, String title, String explanation) {
        JOptionPane.showMessageDialog(parent, keyChangedMessage(explanation), title, JOptionPane.ERROR_MESSAGE);
    }

    // ------------------------------------------------------------------ sharing

    public static JComponent deviceLineMessage() {
        return text("Paste the line the other device shows under Settings, This Device's Key"
                + " (or the line portus-keygen printed). It starts with SHA256:.");
    }

    /** The line pasted, or null if the user cancelled. */
    public static String askDeviceLine(Component parent) {
        JTextField field = focusedWhenShown(WorkbenchTheme.plainText(new JTextField(52)));
        field.setFont(WorkbenchTheme.monoRegular(12f));
        JPanel panel = new JPanel(new BorderLayout(0, 8));
        panel.add(deviceLineMessage(), BorderLayout.NORTH);
        panel.add(field, BorderLayout.CENTER);
        int choice = JOptionPane.showConfirmDialog(parent, panel, "Add Device", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return choice == JOptionPane.OK_OPTION && !field.getText().isBlank() ? field.getText() : null;
    }

    public static JComponent serverPassphraseMessage(boolean making) {
        return text(making
                ? "Choose a passphrase for this computer's server key. It is asked for each time sharing is turned on, and is not stored."
                : "Passphrase for this computer's server key:");
    }

    /**
     * A new passphrase, typed twice; null if the user cancelled. At least 6 characters (keytool's
     * minimum); a shorter one than advised is warned about and may be kept.
     */
    public static char[] askNewPassphrase(Component parent, JComponent message, String title) {
        while (true) {
            JPasswordField first = focusedWhenShown(new JPasswordField(30));
            JPasswordField again = new JPasswordField(30);
            JPanel panel = new JPanel(new GridLayout(0, 1, 0, 6));
            panel.add(message);
            panel.add(first);
            panel.add(again);
            again.putClientProperty("JTextField.placeholderText", "Again");
            if (JOptionPane.showConfirmDialog(parent, panel, title, JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                    != JOptionPane.OK_OPTION) {
                return null;
            }
            char[] typed = first.getPassword();
            char[] repeated = again.getPassword();
            boolean same = java.util.Arrays.equals(typed, repeated);
            java.util.Arrays.fill(repeated, '\0');
            String why = !same ? "The two passphrases are not the same."
                    : typed.length < 6 ? "A passphrase is at least 6 characters." : null;
            if (why != null) {
                java.util.Arrays.fill(typed, '\0');
                JOptionPane.showMessageDialog(parent, text(why), title, JOptionPane.WARNING_MESSAGE);
                continue;
            }
            String advice = portus.protocol.tls.Keygen.passphraseAdvice(typed);
            if (advice != null) {
                Object[] options = {"Use It", "Choose Another"};
                if (JOptionPane.showOptionDialog(parent, text(advice.replace(" (run keygen again to replace the key)", "")), title,
                        JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) != 0) {
                    java.util.Arrays.fill(typed, '\0');
                    continue;
                }
            }
            return typed;
        }
    }

    /** What a new key for this device is called and its passphrase; null if the user cancelled. */
    public record NewKey(String name, char[] passphrase) {
    }

    public static JComponent newKeyMessage() {
        return text("A key for this device to connect to other computers with. Its name is how they list it:"
                + " letters, digits, '.', '_' or '-'.");
    }

    public static NewKey askNewKey(Component parent, String suggestedName) {
        JTextField name = focusedWhenShown(WorkbenchTheme.plainText(new JTextField(suggestedName, 30)));
        while (true) {
            JPanel panel = new JPanel(new BorderLayout(0, 8));
            panel.add(newKeyMessage(), BorderLayout.NORTH);
            panel.add(name, BorderLayout.CENTER);
            if (JOptionPane.showConfirmDialog(parent, panel, "Make a Key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                    != JOptionPane.OK_OPTION) {
                return null;
            }
            String chosen = name.getText().strip();
            if (!chosen.matches("[A-Za-z0-9._-]{1,64}")) {
                JOptionPane.showMessageDialog(parent, text("A name is 1 to 64 letters, digits, '.', '_' or '-', with no spaces."),
                        "Make a Key", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            char[] passphrase = askNewPassphrase(parent, text("Passphrase for the key " + chosen
                    + ". It is asked for when the app first connects to another computer after starting."), "Make a Key");
            return passphrase == null ? null : new NewKey(chosen, passphrase);
        }
    }

    public static JComponent replaceServerKeyMessage() {
        return text("Make a new key for this computer's server? The old one stops working. Each device is refused"
                + " until it accepts the new key: it removes this computer from its server list and connects again.");
    }

    public static boolean confirmReplaceServerKey(Component parent) {
        Object[] options = {"Replace Key", "Cancel"};
        return JOptionPane.showOptionDialog(parent, replaceServerKeyMessage(), "Replace Server Key",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }

    /**
     * What the app says when a server's key has changed: the two keys, and how to accept a key
     * replaced on purpose. There is still no button that accepts it (ADR-0002): that takes
     * removing the server from the list, a step outside this message.
     */
    public static String keyChangedText(String server, String saved, String presented) {
        return "The key of " + server + " has changed. Someone may be intercepting this connection,"
                + " or the key was replaced. Nothing was sent.\n\n"
                + "  saved:     " + saved + "\n"
                + "  presented: " + presented + "\n\n"
                + "If the key was replaced on purpose, check the new one on that computer (Settings, Sharing,"
                + " Server key), then remove this server from the list with × and connect again.";
    }

    public static JComponent noKeyMessage(String server) {
        return text("Connecting to " + server + " needs a key for this device. Make one here, or choose a key file made with portus-keygen.");
    }

    /** 0: make a key, 1: choose a file, -1: cancel. */
    public static int askMakeOrChooseKey(Component parent, String server) {
        Object[] options = {"Make a Key…", "Choose Key File…", "Cancel"};
        int choice = JOptionPane.showOptionDialog(parent, noKeyMessage(server), "Key Needed",
                JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, options, options[0]);
        return choice == 0 || choice == 1 ? choice : -1;
    }

    public static JComponent portTakenMessage(int port, int free) {
        return text(free > 0
                ? "Port " + port + " is in use by another program. Use port " + free + "? Devices then connect to the new address."
                : "Port " + port + " is in use by another program, and so are the 50 after it. Sharing stays off.");
    }

    /** True to move to {@code free}. */
    public static boolean askOtherPort(Component parent, int port, int free) {
        if (free <= 0) {
            JOptionPane.showMessageDialog(parent, portTakenMessage(port, free), "Port in Use", JOptionPane.WARNING_MESSAGE);
            return false;
        }
        Object[] options = {"Use Port " + free, "Cancel"};
        return JOptionPane.showOptionDialog(parent, portTakenMessage(port, free), "Port in Use",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[0]) == 0;
    }

    /** "2 devices are connected and 1 transfer is running; quitting stops sharing." */
    public static String quitText(int devices, int transfers) {
        String who = devices == 0 ? "" : devices == 1 ? "1 device is connected" : devices + " devices are connected";
        String what = transfers == 0 ? "" : transfers == 1 ? "1 transfer is running" : transfers + " transfers are running";
        String both = who.isEmpty() ? what : what.isEmpty() ? who : who + " and " + what;
        return both + "; quitting stops sharing.";
    }

    public static boolean confirmQuit(Component parent, int devices, int transfers) {
        Object[] options = {"Quit", "Cancel"};
        return JOptionPane.showOptionDialog(parent, text(quitText(devices, transfers)), "Quit Portus",
                JOptionPane.DEFAULT_OPTION, JOptionPane.WARNING_MESSAGE, null, options, options[1]) == 0;
    }
}
