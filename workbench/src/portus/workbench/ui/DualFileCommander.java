package portus.workbench.ui;

import portus.workbench.model.ProtocolEvent.FileEntry;
import portus.workbench.model.ProtocolEvent.QueuedTransfer;
import portus.workbench.model.ProtocolEvent.TransferTelemetry;
import portus.workbench.model.ByteSizes;
import portus.workbench.model.FileOrder;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableColumnModel;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.awt.geom.RoundRectangle2D;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

/**
 * The file manager: the local folder on the left, a share on the connected server on the
 * right, and a one-line status bar with the inspector's toggle beneath. The local pane shows
 * one action, Choose Folder…, until a folder is open. Files dropped on the server pane, from
 * the local pane or from the desktop, are uploaded; rows dragged from the server pane to the
 * local pane are downloaded. Both lists take several rows at once (⇧-click, ⌘-click, ⌘A).
 */
public final class DualFileCommander extends JPanel {

    private final DirectoryTableModel clientModel = new DirectoryTableModel();
    private final DirectoryTableModel serverModel = new DirectoryTableModel();
    private final JTable clientTable;
    private final JTable serverTable;

    private static String items(int count) {
        return count + (count == 1 ? " item" : " items");
    }

    private final JLabel clientFooterLabel = new JLabel("0 items");
    private final JLabel serverFooterLabel = new JLabel("0 items");
    /** Where the server picker goes, first in the server pane's path bar. */
    private final JComponent serverChipSlot = (JComponent) Box.createRigidArea(new Dimension(0, 21));
    /**
     * Where the server pane is: the share, then each folder, each a link. With more than one
     * share on offer the share's part opens the menu of them.
     */
    private final Breadcrumbs serverCrumbs = new Breadcrumbs();
    private final JPopupMenu shareMenu = new JPopupMenu();
    private Consumer<String> onShareSelected = name -> { };
    private int shareCount;
    private String selectedShare;

    private final TransferActivityBar activityBar;
    private boolean clientPaneFocused = true;

    /** The local folder shown, or null when none is open. */
    private Path localFolder;
    private final Breadcrumbs localCrumbs = new Breadcrumbs();
    private Consumer<Path> onOpenLocalPath = path -> { };
    private final JButton chooseFolderButton = new JButton("Choose Folder…");
    /** Back to the view with nothing open but Choose Folder…. */
    private final JButton openFolderButton = new JButton(new FolderIcon());
    private final JButton closeFolderButton = new JButton(new CloseIcon());
    private final CardLayout localCards = new CardLayout();
    private final JPanel localCenter = new JPanel(localCards);
    private Runnable onChooseFolder = () -> { };
    private Runnable onCloseFolder = () -> { };
    private Consumer<String> onOpenSubfolder = name -> { };
    private Runnable onEnclosingFolder = () -> { };
    private BiConsumer<List<Path>, String> onFilesDropped = (files, folder) -> { };
    private BiConsumer<List<ServerItem>, Path> onServerItemsDropped = (items, into) -> { };

    /** A row of the server pane, dragged: its path in the share, and whether it is a folder. */
    public record ServerItem(String path, boolean folder) {
    }

    // The server pane's folder: "" for the share's own. Moving up is the same "/" as on the left.
    private String serverFolder = "";
    /** Set when another folder is shown, so the next listing starts at its first row. */
    private boolean serverFolderChanged;
    private Consumer<String> onOpenServerFolder = path -> { };
    // The server pane's buttons: a new folder, and moving the selected items into another folder.
    private final JButton newFolderButton = new JButton(new NewFolderIcon());
    private final JButton moveToButton = new JButton(new MoveToIcon());
    private final JButton newLocalFolderButton = new JButton(new NewFolderIcon());
    private Runnable onNewFolder = () -> { };
    private Runnable onNewLocalFolder = () -> { };
    private Runnable onMoveTo = () -> { };
    private static final int PATH_BAR_HEIGHT = 37;
    private static final int DIVIDER_WIDTH = 30;
    // Between the panes: Upload (→) and Download (←), pointing the way the file goes.
    private final JButton uploadButton = new JButton(new ArrowIcon(true));
    private final JButton downloadButton = new JButton(new ArrowIcon(false));
    private final JButton refreshLocalButton = new JButton(new RefreshIcon());
    private final JButton refreshServerButton = new JButton(new RefreshIcon());
    private Runnable onUploadSelected = () -> { };
    private Runnable onDownloadSelected = () -> { };
    private Runnable onRefreshLocal = () -> { };
    private Runnable onRefreshServer = () -> { };
    private final JPopupMenu localMenu = new JPopupMenu();
    private final JMenuItem localOpen = new JMenuItem("Open");
    private final JMenuItem localUpload = new JMenuItem("Upload");
    private final JMenuItem localRename = new JMenuItem("Rename…");
    private final JMenuItem localDelete = new JMenuItem("Delete…");
    private final JPopupMenu serverMenu = new JPopupMenu();
    private final JMenuItem serverOpen = new JMenuItem("Open");
    private final JMenuItem serverDownload = new JMenuItem("Download");
    private final JMenuItem serverRename = new JMenuItem("Rename…");
    private final JMenuItem serverMove = new JMenuItem("Move To…");
    private final JMenuItem serverDelete = new JMenuItem("Delete…");
    private Runnable onRenameLocal = () -> { };
    private Runnable onDeleteLocal = () -> { };
    private Runnable onRenameRemote = () -> { };
    private Runnable onDeleteRemote = () -> { };
    private BiConsumer<List<String>, String> onMoveRemote = (from, intoFolder) -> { };

    /**
     * What rows of the server pane carry when they are dragged: one line each, "D" or "F" (folder
     * or file), a tab, and the path in the share. Only this application takes it: Finder and
     * other applications are offered nothing (see {@link #installDragAndDrop}).
     */
    private static final DataFlavor SERVER_PATH = new DataFlavor(String.class, "Portus server path");

    public DualFileCommander(
            Consumer<String> onUploadFile,
            Consumer<String> onDownloadFile,
            Consumer<String> onRenameFile,
            Runnable onToggleInspector
    ) {
        setLayout(new BorderLayout(0, 0));
        setBackground(WorkbenchTheme.BG_WINDOW);

        clientTable = createMacTable(clientModel, true);
        serverTable = createMacTable(serverModel, false);

        // Track active pane focus + double-click to upload or download
        clientTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                setClientPaneFocused(true);
                showLocalMenu(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                showLocalMenu(e);
            }

            @Override
            public void mouseClicked(MouseEvent e) {
                setClientPaneFocused(true);
                if (e.getClickCount() == 2 && !e.isPopupTrigger()) openOrUpload(onUploadFile);
            }
        });
        buildLocalMenu();
        serverTable.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                setClientPaneFocused(false);
                showServerMenu(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                showServerMenu(e); // Windows opens a context menu on release, macOS on press
            }

            @Override
            public void mouseClicked(MouseEvent e) {
                setClientPaneFocused(false);
                if (e.getClickCount() == 2 && !e.isPopupTrigger()) openOrDownload(onDownloadFile);
            }
        });
        buildServerMenu(onDownloadFile, onRenameFile);

        // Keyboard ergonomics: Tab cycles panes, Enter triggers transfer, J/K navigates
        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_TAB, 0), "focus_remote");
        clientTable.getActionMap().put("focus_remote", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                setClientPaneFocused(false);
                serverTable.requestFocusInWindow();
            }
        });
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_TAB, 0), "focus_local");
        serverTable.getActionMap().put("focus_local", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                setClientPaneFocused(true);
                clientTable.requestFocusInWindow();
            }
        });

        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ENTER, 0), "upload_enter");
        clientTable.getActionMap().put("upload_enter", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                openOrUpload(onUploadFile);
            }
        });
        Action enclosing = new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                if (localFolder != null && localFolder.getParent() != null) onEnclosingFolder.run();
            }
        };
        int meta = GraphicsEnvironment.isHeadless() ? java.awt.event.InputEvent.META_DOWN_MASK
                : Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_UP, meta), "enclosing_folder");
        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_BACK_SPACE, 0), "enclosing_folder");
        clientTable.getActionMap().put("enclosing_folder", enclosing);
        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_A, meta), "selectAll");
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_A, meta), "selectAll");
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_ENTER, 0), "download_enter");
        serverTable.getActionMap().put("download_enter", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                openOrDownload(onDownloadFile);
            }
        });
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_UP, meta), "enclosing_server_folder");
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_BACK_SPACE, 0), "enclosing_server_folder");
        serverTable.getActionMap().put("enclosing_server_folder", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                if (!serverFolder.isEmpty()) onOpenServerFolder.accept(parentOf(serverFolder));
            }
        });

        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_J, 0), "next_row_local");
        clientTable.getActionMap().put("next_row_local", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = clientTable.getSelectedRow();
                if (r < clientTable.getRowCount() - 1) clientTable.setRowSelectionInterval(r + 1, r + 1);
            }
        });
        clientTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_K, 0), "prev_row_local");
        clientTable.getActionMap().put("prev_row_local", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = clientTable.getSelectedRow();
                if (r > 0) clientTable.setRowSelectionInterval(r - 1, r - 1);
            }
        });

        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_J, 0), "next_row_remote");
        serverTable.getActionMap().put("next_row_remote", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = serverTable.getSelectedRow();
                if (r < serverTable.getRowCount() - 1) serverTable.setRowSelectionInterval(r + 1, r + 1);
            }
        });
        serverTable.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_K, 0), "prev_row_remote");
        serverTable.getActionMap().put("prev_row_remote", new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int r = serverTable.getSelectedRow();
                if (r > 0) serverTable.setRowSelectionInterval(r - 1, r - 1);
            }
        });

        JPanel leftPane = buildPane(
                clientTable,
                clientFooterLabel,
                true
        );

        JPanel rightPane = buildPane(
                serverTable,
                serverFooterLabel,
                false
        );
        leftPane.setMinimumSize(new Dimension(360, 200));
        rightPane.setMinimumSize(new Dimension(360, 200));

        transferButton(uploadButton, "Upload the selected local items (" + shortcut('U') + ")", () -> onUploadSelected.run());
        transferButton(downloadButton, "Download the selected server items (" + shortcut('D') + ")", () -> onDownloadSelected.run());
        uploadButton.getAccessibleContext().setAccessibleName("Upload");
        downloadButton.getAccessibleContext().setAccessibleName("Download");

        // The divider itself carries the transfer buttons: no strip of its own, and they stay
        // between the two lists wherever the divider is dragged. A theme change replaces the
        // look's UI, so the divider is put back each time.
        JSplitPane dualSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPane, rightPane) {
            @Override
            public void updateUI() {
                setUI(new TransferDividerUI());
                revalidate();
            }
        };
        dualSplit.setContinuousLayout(true);
        dualSplit.setBorder(null);
        dualSplit.setDividerSize(DIVIDER_WIDTH);
        dualSplit.setResizeWeight(0.5);
        dualSplit.setBackground(WorkbenchTheme.BG_PANEL);

        activityBar = new TransferActivityBar(onToggleInspector);

        add(dualSplit, BorderLayout.CENTER);
        add(activityBar, BorderLayout.SOUTH);

        installDragAndDrop();
        showLocal(null, List.of());
    }

    // ------------------------------------------------------------------ the local folder

    /** What the local pane's controls ask for: a folder to open, none, a subfolder, the enclosing folder. */
    public void setLocalActions(Runnable onChooseFolder, Runnable onCloseFolder, Consumer<String> onOpenSubfolder, Runnable onEnclosingFolder) {
        this.onChooseFolder = onChooseFolder;
        this.onCloseFolder = onCloseFolder;
        this.onOpenSubfolder = onOpenSubfolder;
        this.onEnclosingFolder = onEnclosingFolder;
    }

    /**
     * Called with the local files and folders dropped on the server pane, and the folder of the
     * share they go into: the one shown, or the folder row they were dropped on.
     */
    public void setOnFilesDropped(BiConsumer<List<Path>, String> onFilesDropped) {
        this.onFilesDropped = onFilesDropped;
    }

    /**
     * What the server pane's own controls ask for: a folder of the share to show (a path, ""
     * for its own folder), and a move of files and folders (paths) into a folder (a path).
     */
    public void setServerActions(Consumer<String> onOpenServerFolder, BiConsumer<List<String>, String> onMoveRemote) {
        this.onOpenServerFolder = onOpenServerFolder;
        this.onMoveRemote = onMoveRemote;
    }

    /** The folder of the share the server pane shows: "" for the share's own folder. */
    public String serverFolder() {
        return serverFolder;
    }

    /** Shows which folder of the share the server pane is in. */
    public void showServerFolder(String folder) {
        String next = folder == null ? "" : folder;
        if (!next.equals(serverFolder)) {
            serverFolderChanged = true;
            // Going up selects the folder just left.
            if (pendingServerSelection == null && isWithinFolder(serverFolder, next)) {
                String rest = next.isEmpty() ? serverFolder : serverFolder.substring(next.length() + 1);
                pendingServerSelection = rest.split("/")[0];
            }
        }
        serverFolder = next;
        updateRemoteHeader();
    }

    /**
     * The server path as links: the share (which opens the menu of shares when there are
     * several), then each folder down to the one shown.
     */
    private void showServerCrumbs() {
        serverCrumbs.setVisible(shareCount > 0 && selectedShare != null);
        if (!serverCrumbs.isVisible()) return;
        List<String> parts = new ArrayList<>();
        parts.add(selectedShare + (shareCount > 1 ? " ▾" : ""));
        if (!serverFolder.isEmpty()) parts.addAll(List.of(serverFolder.split("/")));
        String shown = serverFolder;
        serverCrumbs.setParts(parts, false, i -> {
            if (i == 0 && shareCount > 1) {
                shareMenu.show(serverCrumbs.part(0), 0, serverCrumbs.part(0).getHeight() + 4);
            } else if (i < parts.size() - 1) {
                onOpenServerFolder.accept(i == 0 ? "" : String.join("/", List.of(shown.split("/")).subList(0, i)));
            }
        });
    }

    /** True for {@code path} inside {@code folder}, segment by segment. */
    private static boolean isWithinFolder(String path, String folder) {
        return !path.equals(folder) && (folder.isEmpty() || path.startsWith(folder + "/"));
    }

    private static String parentOf(String path) {
        int slash = path.lastIndexOf('/');
        return slash < 0 ? "" : path.substring(0, slash);
    }

    private static String joined(String folder, String name) {
        return folder.isEmpty() ? name : folder + "/" + name;
    }

    /**
     * What the server pane's buttons and its context menu ask for: a new folder, Move To…, and
     * Delete… (of every row selected).
     */
    public void setServerButtons(Runnable onNewFolder, Runnable onMoveTo, Runnable onDeleteRemote) {
        this.onNewFolder = onNewFolder;
        this.onMoveTo = onMoveTo;
        this.onDeleteRemote = onDeleteRemote;
    }

    /** The context menu of the server pane: the same actions as the menus and the buttons. */
    private void buildServerMenu(Consumer<String> onDownloadFile, Consumer<String> onRenameFile) {
        serverOpen.addActionListener(e -> openOrDownload(onDownloadFile));
        serverDownload.addActionListener(e -> onDownloadSelected.run());
        JMenuItem newFolder = new JMenuItem("New Folder…");
        newFolder.addActionListener(e -> onNewFolder.run());
        serverRename.addActionListener(e -> {
            String sel = getSelectedServerFilename();
            if (sel != null) onRenameFile.accept(sel);
        });
        serverMove.addActionListener(e -> onMoveTo.run());
        serverDelete.addActionListener(e -> onDeleteRemote.run());
        serverMenu.add(serverOpen);
        serverMenu.add(serverDownload);
        serverMenu.addSeparator();
        serverMenu.add(newFolder);
        serverMenu.add(serverRename);
        serverMenu.add(serverMove);
        serverMenu.addSeparator();
        serverMenu.add(serverDelete);
    }

    /**
     * Right-click (or Control-click) on a list: the row under the pointer is selected first, as
     * in Finder, unless it is one of several already selected. On empty space the selection is
     * cleared and only New Folder… applies.
     */
    private static int selectForMenu(JTable table, int entries, MouseEvent e) {
        int row = table.rowAtPoint(e.getPoint());
        if (row < 0 || row >= entries) {
            table.clearSelection();
            return 0;
        }
        if (!table.isRowSelected(row)) table.setRowSelectionInterval(row, row);
        return table.getSelectedRowCount();
    }

    /** Shows {@code items} (and the separators between groups that have any) and hides the rest. */
    private static void showOnly(JPopupMenu menu, java.util.Set<Component> items) {
        Component[] all = menu.getComponents();
        for (Component c : all) {
            if (!(c instanceof JSeparator)) c.setVisible(items.contains(c));
        }
        // A separator shows only between two visible groups.
        for (int i = 0; i < all.length; i++) {
            if (!(all[i] instanceof JSeparator)) continue;
            boolean before = false, after = false;
            for (int j = i - 1; j >= 0 && !(all[j] instanceof JSeparator); j--) before |= all[j].isVisible();
            for (int j = i + 1; j < all.length && !(all[j] instanceof JSeparator); j++) after |= all[j].isVisible();
            all[i].setVisible(before && after);
        }
    }

    private void showServerMenu(MouseEvent e) {
        if (!e.isPopupTrigger() || shareCount == 0) return;
        int selected = selectForMenu(serverTable, serverModel.entries.size(), e);
        setClientPaneFocused(false);
        java.util.Set<Component> shown = new java.util.HashSet<>(List.of(serverMenu.getComponent(3))); // New Folder…
        if (selected > 0) {
            shown.addAll(List.of(serverDownload, serverMove, serverDelete));
            if (selected == 1) {
                shown.add(serverRename);
                if (isSelectedServerFolder()) shown.add(serverOpen);
            }
        }
        showOnly(serverMenu, shown);
        serverMenu.show(serverTable, e.getX(), e.getY());
    }

    /** True when the selected server row is a folder. */
    public boolean isSelectedServerFolder() {
        int row = serverTable.getSelectedRow();
        return row >= 0 && row < serverModel.entries.size() && serverModel.entries.get(row).isFolder();
    }

    private void openOrDownload(Consumer<String> onDownloadFile) {
        String sel = getSelectedServerFilename();
        if (sel == null) return;
        if (isSelectedServerFolder()) onOpenServerFolder.accept(joined(serverFolder, sel));
        else onDownloadFile.accept(sel);
    }

    /** The local folder shown, or null. */
    public Path localFolder() {
        return localFolder;
    }

    /**
     * Shows a local folder and what is in it, or, for null, the one action that opens one. The
     * selection is kept when the folder is the same one read again.
     */
    public void showLocal(Path folder, List<FileEntry> unsorted) {
        List<FileEntry> entries = clientModel.sorted(unsorted);
        boolean same = folder != null && folder.equals(localFolder);
        int row;
        List<String> kept = same && pendingClientSelection == null ? selectedNames(clientTable, clientModel) : List.of();
        if (same) {
            row = rowToKeep(clientTable, clientModel, entries, pendingClientSelection);
        } else {
            row = Math.max(0, pendingClientSelection == null ? 0 : indexOf(entries, pendingClientSelection));
        }
        pendingClientSelection = null;
        // The pane keeps the keyboard when what it shows changes (Choose Folder… or the files).
        boolean hadFocus = chooseFolderButton.isFocusOwner() || clientTable.isFocusOwner();
        localFolder = folder;
        showLocalCrumbs(folder);
        openFolderButton.setVisible(folder != null);
        closeFolderButton.setVisible(folder != null);
        refreshLocalButton.setVisible(folder != null);
        newLocalFolderButton.setVisible(folder != null);
        localCards.show(localCenter, folder == null ? "choose" : "files");
        clientModel.setEntries(folder == null ? List.of() : entries);
        clientFooterLabel.setText(folder == null ? "" : localSummary(entries));
        if (folder != null && !entries.isEmpty()) {
            int r = Math.max(0, Math.min(entries.size() - 1, row));
            clientTable.setRowSelectionInterval(r, r);
            addSelection(clientTable, entries, kept);
        }
        if (hadFocus) focusLocal();
    }

    /**
     * The local path as links: "Home" and the folders below it for anything in the home folder,
     * else the top of the disk and the folders below that.
     */
    private void showLocalCrumbs(Path folder) {
        localCrumbs.setVisible(folder != null);
        if (folder == null) return;
        Path home = Path.of(System.getProperty("user.home")).toAbsolutePath().normalize();
        Path top = folder.startsWith(home) ? home : folder.getRoot();
        List<String> parts = new ArrayList<>();
        List<Path> targets = new ArrayList<>();
        parts.add(top == home ? "Home" : top.toString());
        targets.add(top);
        Path at = top;
        for (Path name : top.relativize(folder)) {
            if (name.toString().isEmpty()) continue;
            at = at.resolve(name);
            parts.add(name.toString());
            targets.add(at);
        }
        localCrumbs.setParts(parts, top != home && top.toString().endsWith(File.separator), i -> {
            if (i < targets.size() - 1) onOpenLocalPath.accept(targets.get(i));
        });
    }

    /** A folder chosen in the local path: one of the folders the open one is in. */
    public void setOnOpenLocalPath(Consumer<Path> onOpenLocalPath) {
        this.onOpenLocalPath = onOpenLocalPath;
    }

    private static String localSummary(List<FileEntry> entries) {
        long bytes = entries.stream().filter(e -> !e.isFolder()).mapToLong(FileEntry::sizeBytes).sum();
        return items(entries.size()) + ", " + ByteSizes.format(bytes) + " total";
    }

    /** The path with the home folder written as "~". */
    static String abbreviated(Path folder) {
        Path home = Path.of(System.getProperty("user.home")).toAbsolutePath().normalize();
        if (folder.equals(home)) return "~";
        if (folder.startsWith(home)) return "~" + File.separator + home.relativize(folder);
        return folder.toString();
    }

    /**
     * Gives the keyboard to the local pane: its files, or Choose Folder… when none is open. Used
     * at start, so the server address field doesn't take it with its text selected, where the
     * first key pressed would replace "this computer".
     */
    public void focusLocal() {
        if (localFolder == null) chooseFolderButton.requestFocusInWindow();
        else clientTable.requestFocusInWindow();
    }

    /** Upload (→) and Download (←) between the panes: each acts on its pane's selected items. */
    public void setTransferActions(Runnable onUploadSelected, Runnable onDownloadSelected) {
        this.onUploadSelected = onUploadSelected;
        this.onDownloadSelected = onDownloadSelected;
    }

    /** Refresh, in each pane's path bar: the local folder, and the server's listing. */
    public void setRefreshActions(Runnable onRefreshLocal, Runnable onRefreshServer) {
        this.onRefreshLocal = onRefreshLocal;
        this.onRefreshServer = onRefreshServer;
    }

    /**
     * The server picker, put where the server is named: first in the right pane's path, before
     * the share and the folder.
     */
    public void setServerChip(JComponent chip) {
        Container bar = serverChipSlot.getParent();
        int at = java.util.Arrays.asList(bar.getComponents()).indexOf(serverChipSlot);
        bar.remove(serverChipSlot);
        chip.setAlignmentY(0.5f);
        bar.add(chip, at);
        bar.revalidate();
    }

    private static void transferButton(JButton button, String tip, Runnable action) {
        button.setToolTipText(tip);
        button.setFocusPainted(false);
        button.setFocusable(false); // the keyboard stays in the list; ⌘U and ⌘D do the same
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setPreferredSize(new Dimension(24, 22));
        button.setMargin(new Insets(0, 0, 0, 0));
        button.addActionListener(e -> action.run());
    }

    /**
     * What the local pane's menu and buttons ask for: Rename… (one row), Delete… (every row
     * selected) and New Folder…. With {@code trash}, Delete… is Move to Trash, which it then is.
     */
    public void setLocalMenuActions(Runnable onRenameLocal, Runnable onDeleteLocal, Runnable onNewLocalFolder, boolean trash) {
        this.onRenameLocal = onRenameLocal;
        this.onDeleteLocal = onDeleteLocal;
        this.onNewLocalFolder = onNewLocalFolder;
        localDelete.setText(trash ? "Move to Trash" : "Delete…");
    }

    /** The context menu of the local pane: Open (a folder), Upload, New Folder…, Rename…, Delete…. */
    private void buildLocalMenu() {
        localOpen.addActionListener(e -> {
            String sel = getSelectedClientFilename();
            if (sel != null) onOpenSubfolder.accept(sel);
        });
        localUpload.addActionListener(e -> onUploadSelected.run());
        JMenuItem newFolder = new JMenuItem("New Folder…");
        newFolder.addActionListener(e -> onNewLocalFolder.run());
        localRename.addActionListener(e -> onRenameLocal.run());
        localDelete.addActionListener(e -> onDeleteLocal.run());
        localMenu.add(localOpen);
        localMenu.add(localUpload);
        localMenu.addSeparator();
        localMenu.add(newFolder);
        localMenu.add(localRename);
        localMenu.addSeparator();
        localMenu.add(localDelete);
    }

    private void showLocalMenu(MouseEvent e) {
        if (!e.isPopupTrigger() || localFolder == null) return;
        int selected = selectForMenu(clientTable, clientModel.entries.size(), e);
        setClientPaneFocused(true);
        java.util.Set<Component> shown = new java.util.HashSet<>(List.of(localMenu.getComponent(3))); // New Folder…
        if (selected > 0) {
            shown.addAll(List.of(localUpload, localDelete));
            if (selected == 1) {
                shown.add(localRename);
                if (isSelectedClientFolder()) shown.add(localOpen);
            }
        }
        showOnly(localMenu, shown);
        localMenu.show(clientTable, e.getX(), e.getY());
    }

    /** True when the selected local row is a folder. */
    public boolean isSelectedClientFolder() {
        int row = clientTable.getSelectedRow();
        return row >= 0 && row < clientModel.entries.size() && clientModel.entries.get(row).isFolder();
    }

    private void openOrUpload(Consumer<String> onUploadFile) {
        String sel = getSelectedClientFilename();
        if (sel == null) return;
        if (isSelectedClientFolder()) onOpenSubfolder.accept(sel);
        else onUploadFile.accept(sel);
    }

    /**
     * Rows dragged between the panes. The server pane takes local files and folders (from the
     * local pane or from Finder) and uploads them, and takes its own rows, dropped on one of its
     * folders, and moves them there. The local pane takes server rows and downloads them, into
     * the folder shown or the folder row they are dropped on. The local pane gives its rows as
     * files, so other applications can take them too.
     *
     * <p>Server rows can't be dropped on Finder: Swing can only hand over files that already
     * exist, and these are not here until downloaded. Finder's way (file promises) is not
     * reachable from Java.
     */
    private void installDragAndDrop() {
        TransferHandler serverHandler = new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport support) {
                if (support.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) return shareCount > 0;
                if (!support.isDataFlavorSupported(SERVER_PATH)) return false;
                // Rows of this pane move only onto a folder that is not one of them, or inside one.
                FileEntry onto = folderUnder(support, serverTable, serverModel);
                if (onto == null) return false;
                if ((support.getSourceDropActions() & MOVE) != 0) support.setDropAction(MOVE);
                try {
                    return canMoveInto(serverItems(support), joined(serverFolder, onto.name()));
                } catch (UnsupportedFlavorException | java.io.IOException | RuntimeException e) {
                    return true; // some platforms don't hand the data over until the drop
                }
            }

            @Override
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) return false;
                FileEntry onto = folderUnder(support, serverTable, serverModel);
                String into = onto == null ? serverFolder : joined(serverFolder, onto.name());
                try {
                    if (support.isDataFlavorSupported(SERVER_PATH)) {
                        List<ServerItem> items = serverItems(support);
                        if (!canMoveInto(items, into)) return false;
                        onMoveRemote.accept(items.stream().map(ServerItem::path).toList(), into);
                        return true;
                    }
                    @SuppressWarnings("unchecked")
                    List<File> files = (List<File>) support.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
                    onFilesDropped.accept(files.stream().map(File::toPath).toList(), into);
                    return true;
                } catch (UnsupportedFlavorException | java.io.IOException e) {
                    return false;
                }
            }

            @Override
            public int getSourceActions(JComponent c) {
                return COPY_OR_MOVE; // moved within the server pane, copied (downloaded) to the local one
            }

            @Override
            protected Transferable createTransferable(JComponent c) {
                List<FileEntry> selected = selectedServerEntries();
                if (selected.isEmpty()) return null;
                StringBuilder lines = new StringBuilder();
                for (FileEntry e : selected) {
                    lines.append(e.isFolder() ? 'D' : 'F').append('\t').append(joined(serverFolder, e.name())).append('\n');
                }
                return new OneFlavor(SERVER_PATH, lines.toString());
            }
        };
        serverTable.setTransferHandler(serverHandler);
        serverTable.setFillsViewportHeight(true);
        serverTable.setDropMode(DropMode.ON);
        if (!GraphicsEnvironment.isHeadless()) serverTable.setDragEnabled(true);

        if (!GraphicsEnvironment.isHeadless()) clientTable.setDragEnabled(true); // headless Swing refuses it
        clientTable.setDropMode(DropMode.ON);
        clientTable.setTransferHandler(new TransferHandler() {
            @Override
            public boolean canImport(TransferSupport support) {
                if (localFolder == null || !support.isDataFlavorSupported(SERVER_PATH)) return false;
                if ((support.getSourceDropActions() & COPY) != 0) support.setDropAction(COPY);
                return true;
            }

            @Override
            public boolean importData(TransferSupport support) {
                if (!canImport(support)) return false;
                FileEntry onto = folderUnder(support, clientTable, clientModel);
                Path into = onto == null ? localFolder : localFolder.resolve(onto.name());
                try {
                    onServerItemsDropped.accept(serverItems(support), into);
                    return true;
                } catch (UnsupportedFlavorException | java.io.IOException | RuntimeException e) {
                    return false;
                }
            }

            @Override
            public int getSourceActions(JComponent c) {
                return COPY;
            }

            @Override
            protected Transferable createTransferable(JComponent c) {
                if (localFolder == null) return null;
                // Folders too: one dropped on the server pane is uploaded with what is in it.
                List<File> files = selectedClientEntries().stream().map(e -> localFolder.resolve(e.name()).toFile()).toList();
                return files.isEmpty() ? null : new OneFlavor(DataFlavor.javaFileListFlavor, files);
            }
        });
    }

    /** The folder row under a drop, or null for anywhere else (the folder shown). */
    private static FileEntry folderUnder(TransferHandler.TransferSupport support, JTable table, DirectoryTableModel model) {
        if (!support.isDrop() || !(support.getDropLocation() instanceof JTable.DropLocation at)) return null;
        int row = at.getRow();
        if (row < 0 || row >= model.entries.size()) return null;
        FileEntry entry = model.entries.get(row);
        return entry.isFolder() ? entry : null;
    }

    /** True if every item can go into {@code into}: none is it or holds it, and not all are there already. */
    private static boolean canMoveInto(List<ServerItem> items, String into) {
        boolean any = false;
        for (ServerItem item : items) {
            if (into.equals(item.path()) || into.startsWith(item.path() + "/")) return false;
            any |= !into.equals(parentOf(item.path()));
        }
        return any;
    }

    private static List<ServerItem> serverItems(TransferHandler.TransferSupport support) throws UnsupportedFlavorException, java.io.IOException {
        String lines = (String) support.getTransferable().getTransferData(SERVER_PATH);
        List<ServerItem> items = new ArrayList<>();
        for (String line : lines.split("\n")) {
            if (line.length() > 2 && line.charAt(1) == '\t') items.add(new ServerItem(line.substring(2), line.charAt(0) == 'D'));
        }
        return items;
    }

    /** What a drag carries, in one flavor. */
    private record OneFlavor(DataFlavor flavor, Object data) implements Transferable {
        @Override
        public DataFlavor[] getTransferDataFlavors() {
            return new DataFlavor[]{flavor};
        }

        @Override
        public boolean isDataFlavorSupported(DataFlavor f) {
            return flavor.equals(f);
        }

        @Override
        public Object getTransferData(DataFlavor f) throws UnsupportedFlavorException {
            if (!isDataFlavorSupported(f)) throw new UnsupportedFlavorException(f);
            return data;
        }
    }

    /** Called with server rows dropped on the local pane, and the local folder they go into. */
    public void setOnServerItemsDropped(BiConsumer<List<ServerItem>, Path> onServerItemsDropped) {
        this.onServerItemsDropped = onServerItemsDropped;
    }

    /** The rows selected in the local pane, in the order shown; none when no folder is open. */
    public List<FileEntry> selectedClientEntries() {
        return selected(clientTable, clientModel);
    }

    /** The rows selected in the server pane, in the order shown. */
    public List<FileEntry> selectedServerEntries() {
        return selected(serverTable, serverModel);
    }

    private static List<FileEntry> selected(JTable table, DirectoryTableModel model) {
        List<FileEntry> rows = new ArrayList<>();
        for (int row : table.getSelectedRows()) {
            if (row >= 0 && row < model.entries.size()) rows.add(model.entries.get(row));
        }
        return rows;
    }

    /** A shortcut as this system writes it: "⌘U" on the Mac, "Ctrl+U" elsewhere, as the menus show it. */
    static String shortcut(char key) {
        boolean mac = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("mac");
        return (mac ? "⌘" : "Ctrl+") + key;
    }

    /** Selects every row of a pane: for tests, and what ⌘A does. */
    public void selectAll(boolean serverPane) {
        (serverPane ? serverTable : clientTable).selectAll();
    }

    public boolean isClientPaneFocused() {
        return clientPaneFocused;
    }

    public void setClientPaneFocused(boolean clientFocused) {
        if (this.clientPaneFocused != clientFocused) {
            this.clientPaneFocused = clientFocused;
            clientTable.repaint();
            serverTable.repaint();
        }
    }

    /** A file to select in the next live refresh (the one just uploaded, downloaded or renamed). */
    private String pendingClientSelection;
    private String pendingServerSelection;

    /** Selects {@code name} in the Local (false) or Remote (true) pane at the next refresh. */
    public void selectAfterRefresh(boolean serverPane, String name) {
        if (serverPane) pendingServerSelection = name;
        else pendingClientSelection = name;
    }

    /**
     * A live refresh: the panes show the new listings and keep what was selected. Each pane
     * selects, in order: a file named by {@link #selectAfterRefresh}, the file that was selected
     * before, or the row where it was (so after a delete, the next file). It never jumps back to
     * the first row just because the listing was reloaded.
     */
    public void refreshDirectories(Path clientFolder, List<FileEntry> clientEntries, List<FileEntry> unsortedServer) {
        showLocal(clientFolder, clientEntries);
        showServer(unsortedServer);
    }

    public void showServer(List<FileEntry> unsortedServer) {
        List<FileEntry> serverEntries = serverModel.sorted(unsortedServer);
        List<String> kept = serverFolderChanged || pendingServerSelection != null ? List.of() : selectedNames(serverTable, serverModel);
        int serverRow = serverFolderChanged
                ? Math.max(0, pendingServerSelection == null ? 0 : indexOf(serverEntries, pendingServerSelection))
                : rowToKeep(serverTable, serverModel, serverEntries, pendingServerSelection);
        serverFolderChanged = false;
        pendingServerSelection = null;
        updateServer(serverEntries, serverRow);
        if (!serverEntries.isEmpty()) addSelection(serverTable, serverEntries, kept);
    }

    /** The names of the rows selected now: kept selected when the same folder is listed again. */
    private static List<String> selectedNames(JTable table, DirectoryTableModel model) {
        return selected(table, model).stream().map(FileEntry::name).toList();
    }

    /** Selects, besides the row already selected, every row still there of {@code names}. */
    private static void addSelection(JTable table, List<FileEntry> entries, List<String> names) {
        if (names.size() < 2) return;
        for (String name : names) {
            int at = indexOf(entries, name);
            if (at >= 0) table.addRowSelectionInterval(at, at);
        }
    }

    private static int rowToKeep(JTable table, DirectoryTableModel model, List<FileEntry> next, String preferred) {
        if (preferred != null) {
            int at = indexOf(next, preferred);
            if (at >= 0) return at;
        }
        int selected = table.getSelectedRow();
        if (selected < 0 || selected >= model.entries.size()) return 0;
        int at = indexOf(next, model.entries.get(selected).name());
        return at >= 0 ? at : selected; // gone (deleted or renamed): stay at the same row
    }

    private static int indexOf(List<FileEntry> entries, String name) {
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i).name().equals(name)) return i;
        }
        return -1;
    }

    /** Both panes at once: for the first paint and for tests. */
    public void updateDirectories(Path clientFolder, List<FileEntry> clientEntries, List<FileEntry> serverEntries, int clientSel, int serverSel) {
        localFolder = null; // a new folder: the row given is used, not the one kept
        pendingClientSelection = clientFolder == null || clientEntries.isEmpty() ? null
                : clientEntries.get(Math.max(0, Math.min(clientEntries.size() - 1, clientSel))).name();
        showLocal(clientFolder, clientEntries);
        List<FileEntry> sorted = serverModel.sorted(serverEntries);
        int row = serverEntries.isEmpty() ? 0
                : sorted.indexOf(serverEntries.get(Math.max(0, Math.min(serverEntries.size() - 1, serverSel))));
        updateServer(sorted, row);
    }

    private void updateServer(List<FileEntry> serverEntries, int serverSel) {
        serverModel.setEntries(serverEntries);
        moveToButton.setEnabled(!serverEntries.isEmpty());
        long serverBytes = serverEntries.stream().mapToLong(FileEntry::sizeBytes).filter(b -> b >= 0).sum();
        serverFooterLabel.setText(items(serverEntries.size()) + ", " + ByteSizes.format(serverBytes) + " total");
        if (!serverEntries.isEmpty()) {
            int row = Math.max(0, Math.min(serverEntries.size() - 1, serverSel));
            serverTable.setRowSelectionInterval(row, row);
        }
    }

    public void updateBanner(String title, String subtitle, boolean isErrorState) {
        activityBar.setStatusText(title, subtitle, isErrorState);
    }

    public void updateTelemetry(TransferTelemetry telemetry) {
        activityBar.setTelemetry(telemetry);
    }

    public void setInspectorExpanded(boolean expanded) {
        activityBar.setInspectorExpanded(expanded);
    }

    /** The transfers asked for and not yet finished: × cancels the running one, "N waiting" lists the rest. */
    public void setTransferQueue(List<QueuedTransfer> transfers) {
        activityBar.setQueue(transfers);
    }

    /** What × beside a transfer and Cancel All ask for. */
    public void setCancelActions(LongConsumer onCancel, Runnable onCancelAll) {
        activityBar.setCancelActions(onCancel, onCancelAll);
    }

    /** The panel "N waiting" opens, as it will be shown: for checking what it draws. */
    public JPopupMenu transferQueueMenu() {
        return activityBar.queueMenu();
    }

    /** The server now being browsed: no shares until it has listed them. */
    public void setRemoteEndpoint(String endpoint) {
        serverTable.setToolTipText(null);
        setShares(List.of(), null);
        activityBar.setStatusDetail("Connected to " + endpoint);
    }

    /** Called with a share's name when the user picks another one. */
    public void setOnShareSelected(Consumer<String> onShareSelected) {
        this.onShareSelected = onShareSelected == null ? name -> { } : onShareSelected;
    }

    /**
     * The shares the server offers and the one being shown. One share is named and nothing
     * more; several can be chosen among. The names are the server's text and are drawn literally.
     */
    public void setShares(List<String> names, String selected) {
        shareCount = names.size();
        selectedShare = selected;
        shareMenu.removeAll();
        for (String name : names) {
            JCheckBoxMenuItem item = WorkbenchTheme.plainText(new JCheckBoxMenuItem());
            item.setText(name);
            item.setSelected(name.equals(selected));
            // The share already shown: back to its top, as its part of the path does with one share.
            item.addActionListener(e -> {
                if (name.equals(selectedShare)) onOpenServerFolder.accept("");
                else onShareSelected.accept(name);
            });
            shareMenu.add(item);
        }
        updateRemoteHeader();
    }

    /** The menu of shares, as it will be shown: for checking what it draws. */
    public JPopupMenu shareMenu() {
        return shareMenu;
    }

    private void updateRemoteHeader() {
        showServerCrumbs();
        refreshServerButton.setVisible(shareCount > 0);
        newFolderButton.setVisible(shareCount > 0);
        moveToButton.setVisible(shareCount > 0);
    }

    public String getSelectedClientFilename() {
        int row = clientTable.getSelectedRow();
        if (row >= 0 && row < clientModel.entries.size()) {
            return clientModel.entries.get(row).name();
        }
        if (!clientModel.entries.isEmpty()) {
            return clientModel.entries.get(0).name();
        }
        return null;
    }

    public String getSelectedServerFilename() {
        int row = serverTable.getSelectedRow();
        if (row >= 0 && row < serverModel.entries.size()) {
            return serverModel.entries.get(row).name();
        }
        if (!serverModel.entries.isEmpty()) {
            return serverModel.entries.get(0).name();
        }
        return null;
    }

    private JPanel buildPane(
            JTable table,
            JLabel footerLabel,
            boolean localPane
    ) {
        JPanel pane = new JPanel(new BorderLayout(0, 0));
        pane.setBackground(WorkbenchTheme.BG_PANEL);
        if (localPane) {
            pane.setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, WorkbenchTheme.BORDER_SUBTLE));
        }

        // Clean path bar (Transmit style)
        // Both path bars are one height, whatever they hold, so the two lists start level.
        JPanel pathBar = new JPanel(new BorderLayout(8, 0)) {
            @Override
            public Dimension getPreferredSize() {
                return new Dimension(super.getPreferredSize().width, PATH_BAR_HEIGHT);
            }
        };
        pathBar.setBackground(WorkbenchTheme.BG_ELEVATED);
        pathBar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(7, 14, 7, 14)
        ));

        // Left to right, as the pane's path reads: what it shows (a folder button, or the server),
        // then the path, each folder a link to it, whose middle folds into "…" only when the bar
        // is too narrow. Up one folder is the folder before the last, ⌫, or ⌘↑, as in Finder.
        JPanel leftPath = new JPanel();
        leftPath.setLayout(new BoxLayout(leftPath, BoxLayout.X_AXIS));
        leftPath.setOpaque(false);
        leftPath.add(Box.createHorizontalStrut(8));
        if (localPane) {
            iconButton(openFolderButton, "Choose Folder…", e -> onChooseFolder.run());
            iconButton(closeFolderButton, "Close Folder", e -> onCloseFolder.run());
            leftPath.add(openFolderButton);
        } else {
            leftPath.add(serverChipSlot);
        }
        leftPath.add(Box.createHorizontalStrut(12));
        Breadcrumbs crumbs = localPane ? localCrumbs : serverCrumbs;
        crumbs.setVisible(false);
        leftPath.add(crumbs);
        if (localPane) {
            leftPath.add(Box.createHorizontalStrut(8));
            leftPath.add(closeFolderButton);
        }
        leftPath.add(Box.createHorizontalGlue());
        for (Component c : leftPath.getComponents()) ((JComponent) c).setAlignmentY(0.5f);

        pathBar.add(leftPath, BorderLayout.CENTER);
        JPanel rightPath = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 0));
        rightPath.setOpaque(false);
        rightPath.add(Box.createVerticalStrut(21));
        if (localPane) {
            iconButton(refreshLocalButton, "Refresh", e -> onRefreshLocal.run());
            iconButton(newLocalFolderButton, "New Folder", e -> onNewLocalFolder.run());
            rightPath.add(refreshLocalButton);
            rightPath.add(newLocalFolderButton);
            newLocalFolderButton.setVisible(false);
        } else {
            iconButton(refreshServerButton, "Refresh", e -> onRefreshServer.run());
            iconButton(newFolderButton, "New Folder", e -> onNewFolder.run());
            iconButton(moveToButton, "Move To…", e -> onMoveTo.run());
            rightPath.add(refreshServerButton);
            rightPath.add(newFolderButton);
            rightPath.add(moveToButton);
            refreshServerButton.setVisible(false);
            newFolderButton.setVisible(false);
            moveToButton.setVisible(false);
        }
        pathBar.add(rightPath, BorderLayout.EAST);

        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.getViewport().setBackground(WorkbenchTheme.BG_PANEL);

        // Subtle footer summary bar
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(WorkbenchTheme.BG_PANEL);
        footer.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, WorkbenchTheme.BORDER_SUBTLE),
                new EmptyBorder(6, 14, 6, 14)
        ));
        footerLabel.setFont(WorkbenchTheme.uiRegular(11.0f));
        footerLabel.setForeground(WorkbenchTheme.TEXT_MUTED);
        footer.add(footerLabel, BorderLayout.WEST);

        pane.add(pathBar, BorderLayout.NORTH);
        if (localPane) {
            JButton choose = chooseFolderButton;
            choose.addActionListener(e -> onChooseFolder.run());
            JPanel empty = new JPanel(new GridBagLayout());
            empty.setBackground(WorkbenchTheme.BG_PANEL);
            empty.add(choose);
            localCenter.add(scroll, "files");
            localCenter.add(empty, "choose");
            pane.add(localCenter, BorderLayout.CENTER);
        } else {
            scroll.setTransferHandler(null); // set with the table's in installDragAndDrop
            pane.add(scroll, BorderLayout.CENTER);
        }
        pane.add(footer, BorderLayout.SOUTH);
        return pane;
    }

    static void iconButton(JButton button, String name, java.awt.event.ActionListener action) {
        button.setContentAreaFilled(false);
        button.setBorderPainted(false);
        button.setFocusPainted(false);
        button.setMargin(new Insets(0, 0, 0, 0));
        button.setBorder(new EmptyBorder(0, 0, 0, 0));
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.getAccessibleContext().setAccessibleName(name);
        button.setToolTipText(name);
        button.addActionListener(action);
    }

    private JTable createMacTable(DirectoryTableModel model, boolean isClientTable) {
        JTable table = new JTable(model);
        table.setBackground(WorkbenchTheme.BG_PANEL);
        table.setForeground(WorkbenchTheme.TEXT_PRIMARY);
        table.setSelectionBackground(WorkbenchTheme.BG_SELECTION);
        table.setSelectionForeground(WorkbenchTheme.TEXT_ON_SELECTION);
        table.setRowHeight(30);
        table.setShowHorizontalLines(false);
        table.setShowVerticalLines(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);

        JTableHeader header = table.getTableHeader();
        header.setReorderingAllowed(false);
        header.setPreferredSize(new Dimension(100, 26));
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
                lbl.setFont(WorkbenchTheme.uiBold(11.0f));
                lbl.setHorizontalAlignment(column == 3 ? SwingConstants.RIGHT : SwingConstants.LEFT);
                DirectoryTableModel m = (DirectoryTableModel) t.getModel();
                boolean sorted = m.sortColumn.ordinal() == t.convertColumnIndexToModel(column);
                lbl.setIcon(sorted ? new SortIcon(m.ascending) : null);
                lbl.setHorizontalTextPosition(SwingConstants.LEADING);
                lbl.setIconTextGap(5);
                lbl.setBorder(BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                        new EmptyBorder(0, 14, 0, 14)
                ));
                return lbl;
            }
        });

        header.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        header.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                int column = table.convertColumnIndexToModel(header.columnAtPoint(e.getPoint()));
                if (column < 0) return;
                int row = table.getSelectedRow();
                String selected = row >= 0 && row < model.entries.size() ? model.entries.get(row).name() : null;
                model.sortBy(column);
                header.repaint();
                int at = selected == null ? -1 : indexOf(model.entries, selected);
                if (at >= 0) {
                    table.setRowSelectionInterval(at, at);
                    table.scrollRectToVisible(table.getCellRect(at, 0, true));
                }
            }
        });

        TableColumnModel cols = table.getColumnModel();
        cols.getColumn(0).setPreferredWidth(230); // Name
        cols.getColumn(1).setPreferredWidth(150); // Date Modified
        cols.getColumn(2).setPreferredWidth(105); // Kind
        cols.getColumn(3).setPreferredWidth(90);  // Size
        // The widest size shown ("1023.99 MiB") always fits: a narrow window takes from the
        // other columns. Measured in the font it is drawn in, which differs by system.
        int sizeWidth = table.getFontMetrics(WorkbenchTheme.monoRegular(11.5f)).stringWidth("1023.99 MiB") + 20;
        cols.getColumn(3).setMinWidth(sizeWidth);
        cols.getColumn(3).setPreferredWidth(Math.max(90, sizeWidth));

        MacDirectoryCellRenderer renderer = new MacDirectoryCellRenderer(model, isClientTable);
        for (int i = 0; i < cols.getColumnCount(); i++) {
            cols.getColumn(i).setCellRenderer(renderer);
        }
        table.setAutoCreateColumnsFromModel(false);
        return table;
    }

    /** An X in the secondary text colour, the size of the folder outline. */
    static final class CloseIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
            g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.draw(new java.awt.geom.Line2D.Float(x + 3.5f, y + 3.5f, x + 10.5f, y + 10.5f));
            g2.draw(new java.awt.geom.Line2D.Float(x + 10.5f, y + 3.5f, x + 3.5f, y + 10.5f));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 14;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    /** The sort direction beside a column's name: a small triangle, up for ascending. */
    private static final class SortIcon implements Icon {
        private final boolean ascending;

        SortIcon(boolean ascending) {
            this.ascending = ascending;
        }

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_MUTED);
            java.awt.geom.Path2D.Float t = new java.awt.geom.Path2D.Float();
            if (ascending) {
                t.moveTo(x + 1f, y + 7f); t.lineTo(x + 7f, y + 7f); t.lineTo(x + 4f, y + 3f);
            } else {
                t.moveTo(x + 1f, y + 3f); t.lineTo(x + 7f, y + 3f); t.lineTo(x + 4f, y + 7f);
            }
            t.closePath();
            g2.fill(t);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 8;
        }

        @Override
        public int getIconHeight() {
            return 10;
        }
    }

    /** A folder outline in the secondary text colour, drawn rather than taken from a font. */
    private static final class FolderIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
            g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            java.awt.geom.Path2D.Float outline = new java.awt.geom.Path2D.Float();
            outline.moveTo(x + 1.5f, y + 2.5f);
            outline.lineTo(x + 5.5f, y + 2.5f);
            outline.lineTo(x + 7f, y + 4f);
            outline.lineTo(x + 13.5f, y + 4f);
            outline.lineTo(x + 13.5f, y + 11.5f);
            outline.lineTo(x + 1.5f, y + 11.5f);
            outline.closePath();
            g2.draw(outline);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 15;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    /**
     * The divider between the panes, holding Upload (→) above Download (←) at its middle. It
     * carries the path bars' band across the top and a hairline down each side; it drags like
     * any divider everywhere but on the two buttons.
     */
    private final class TransferDividerUI extends javax.swing.plaf.basic.BasicSplitPaneUI {
        @Override
        public javax.swing.plaf.basic.BasicSplitPaneDivider createDefaultDivider() {
            javax.swing.plaf.basic.BasicSplitPaneDivider divider = new javax.swing.plaf.basic.BasicSplitPaneDivider(this) {
                @Override
                public void paint(Graphics g) {
                    int w = getWidth(), h = getHeight();
                    g.setColor(WorkbenchTheme.BG_PANEL);
                    g.fillRect(0, 0, w, h);
                    g.setColor(WorkbenchTheme.BG_ELEVATED);
                    g.fillRect(0, 0, w, PATH_BAR_HEIGHT);
                    g.setColor(WorkbenchTheme.BORDER_SUBTLE);
                    g.drawLine(0, PATH_BAR_HEIGHT - 1, w, PATH_BAR_HEIGHT - 1);
                    g.drawLine(0, 0, 0, h);
                    g.drawLine(w - 1, 0, w - 1, h);
                    super.paint(g); // the buttons (the divider is an AWT container, not a JComponent)
                }
            };
            divider.setBorder(null);
            divider.setLayout(new GridBagLayout());
            JPanel arrows = new JPanel(new GridLayout(2, 1, 0, 8));
            arrows.setOpaque(false);
            arrows.add(uploadButton);
            arrows.add(downloadButton);
            divider.add(arrows);
            return divider;
        }
    }

    /** A horizontal arrow for the transfer buttons: right for Upload, left for Download. */
    private static final class ArrowIcon implements Icon {
        private final boolean right;

        ArrowIcon(boolean right) {
            this.right = right;
        }

        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(c.isEnabled() ? WorkbenchTheme.TEXT_PRIMARY : WorkbenchTheme.TEXT_MUTED);
            g2.setStroke(new BasicStroke(1.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            float mid = y + 7f, from = x + 2f, to = x + 14f;
            g2.draw(new java.awt.geom.Line2D.Float(from, mid, to, mid));
            float tip = right ? to : from, back = right ? to - 4.5f : from + 4.5f;
            g2.draw(new java.awt.geom.Line2D.Float(back, mid - 4.5f, tip, mid));
            g2.draw(new java.awt.geom.Line2D.Float(back, mid + 4.5f, tip, mid));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 16;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    /**
     * A circular arrow: Refresh, as macOS draws it. Most of a circle drawn clockwise, ending at
     * the top with a filled head that points on round to the right, and a gap after it.
     */
    private static final class RefreshIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
            g2.setStroke(new BasicStroke(1.25f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            float cx = x + 7.5f, cy = y + 7.8f, r = 4.6f;
            // Java's arcs turn anticlockwise for a positive extent: start at the upper right
            // (40 degrees) and go 300 degrees clockwise, to just past the top (100 degrees).
            double startDeg = 40, extentDeg = -300;
            g2.draw(new java.awt.geom.Arc2D.Float(cx - r, cy - r, 2 * r, 2 * r, (float) startDeg, (float) extentDeg, java.awt.geom.Arc2D.OPEN));
            double end = Math.toRadians(startDeg + extentDeg);
            float ex = cx + r * (float) Math.cos(end), ey = cy - r * (float) Math.sin(end);
            // Clockwise on screen, the direction of travel at angle t is (sin t, cos t).
            float dx = (float) Math.sin(end), dy = (float) Math.cos(end);
            float nx = -dy, ny = dx;
            java.awt.geom.Path2D.Float head = new java.awt.geom.Path2D.Float();
            head.moveTo(ex + 2.1f * dx, ey + 2.1f * dy);
            head.lineTo(ex - 1.1f * dx + 2.1f * nx, ey - 1.1f * dy + 2.1f * ny);
            head.lineTo(ex - 1.1f * dx - 2.1f * nx, ey - 1.1f * dy - 2.1f * ny);
            head.closePath();
            g2.fill(head);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 15;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    /** The folder outline with a plus inside: New Folder. */
    private static final class NewFolderIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            new FolderIcon().paintIcon(c, g, x, y);
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
            g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.draw(new java.awt.geom.Line2D.Float(x + 7.5f, y + 5.8f, x + 7.5f, y + 9.8f));
            g2.draw(new java.awt.geom.Line2D.Float(x + 5.5f, y + 7.8f, x + 9.5f, y + 7.8f));
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 15;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    /** The folder outline with an arrow going in: Move To…. */
    private static final class MoveToIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            new FolderIcon().paintIcon(c, g, x, y);
            Graphics2D g2 = (Graphics2D) g.create();
            WorkbenchTheme.enableRetinaHints(g2);
            g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
            g2.setStroke(new BasicStroke(1.2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g2.draw(new java.awt.geom.Line2D.Float(x + 4.5f, y + 7.8f, x + 10f, y + 7.8f));
            java.awt.geom.Path2D.Float head = new java.awt.geom.Path2D.Float();
            head.moveTo(x + 8f, y + 5.8f);
            head.lineTo(x + 10f, y + 7.8f);
            head.lineTo(x + 8f, y + 9.8f);
            g2.draw(head);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 15;
        }

        @Override
        public int getIconHeight() {
            return 14;
        }
    }

    private static final class DirectoryTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Name", "Date Modified", "Kind", "Size"};
        private List<FileEntry> entries = new ArrayList<>();
        private FileOrder.Column sortColumn = FileOrder.Column.NAME;
        private boolean ascending = true;

        /** {@code entries} in this pane's order: folders first, then the chosen column. */
        List<FileEntry> sorted(List<FileEntry> entries) {
            List<FileEntry> copy = new ArrayList<>(entries);
            copy.sort(FileOrder.of(sortColumn, ascending));
            return copy;
        }

        /** A click on a column header: sort by it, or, if it is already the one, the other way. */
        void sortBy(int column) {
            FileOrder.Column chosen = FileOrder.Column.values()[column];
            ascending = chosen != sortColumn || !ascending;
            sortColumn = chosen;
            entries = sorted(entries);
            fireTableDataChanged();
        }

        void setEntries(List<FileEntry> newEntries) {
            this.entries = new ArrayList<>(newEntries);
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return entries.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FileEntry e = entries.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> e.name();
                case 1 -> modified(e.lastModifiedEpochMs());
                case 2 -> friendlyKind(e.formatBadge());
                case 3 -> e.sizeBytes() < 0 ? "—" : ByteSizes.format(e.sizeBytes());
                default -> "";
            };
        }

        /** As Finder says it: "Today at 14:03", "Yesterday at 09:12", else the date and time. */
        static String modified(long epochMs) {
            if (epochMs <= 0) return "—";
            java.time.ZoneId zone = java.time.ZoneId.systemDefault();
            java.time.ZonedDateTime when = java.time.Instant.ofEpochMilli(epochMs).atZone(zone);
            java.time.LocalDate today = java.time.LocalDate.now(zone);
            String time = when.format(java.time.format.DateTimeFormatter.ofLocalizedTime(java.time.format.FormatStyle.SHORT));
            if (when.toLocalDate().equals(today)) return "Today at " + time;
            if (when.toLocalDate().equals(today.minusDays(1))) return "Yesterday at " + time;
            return when.format(java.time.format.DateTimeFormatter.ofLocalizedDate(java.time.format.FormatStyle.MEDIUM)) + " at " + time;
        }

        private static String friendlyKind(String raw) {
            if (raw == null) return "Document";
            return switch (raw.toUpperCase()) {
                case "PCAP" -> "PCAP Capture";
                case "JPG", "JPEG" -> "JPEG Image";
                case "DUMP", "BIN" -> "Binary Data";
                case "PARQUET" -> "Parquet Table";
                case "MD" -> "Markdown";
                case "TXT" -> "Plain Text";
                case "LOG" -> "Log File";
                case "JSON" -> "JSON Config";
                case "FOLDER" -> "Folder";
                default -> raw;
            };
        }
    }

    private final class MacDirectoryCellRenderer extends DefaultTableCellRenderer {
        private final DirectoryTableModel model;
        private final boolean isClientTable;

        MacDirectoryCellRenderer(DirectoryTableModel model, boolean isClientTable) {
            this.model = model;
            this.isClientTable = isClientTable;
            WorkbenchTheme.plainText(this); // cells show file names: never as HTML
        }

        @Override
        public Component getTableCellRendererComponent(
                JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            JLabel lbl = (JLabel) super.getTableCellRendererComponent(table, value, isSelected, false, row, column);
            FileEntry entry = row < model.entries.size() ? model.entries.get(row) : null;
            boolean highlighted = entry != null && entry.isHighlighted();
            boolean paneActive = (isClientTable == clientPaneFocused);
            // White text only on the accent; a selection in the other pane is a quiet fill.
            boolean onAccent = isSelected && paneActive;

            if (isSelected) {
                lbl.setBackground(paneActive ? WorkbenchTheme.BG_SELECTION : WorkbenchTheme.BG_SUBTLE);
            } else {
                lbl.setBackground(row % 2 == 0 ? WorkbenchTheme.BG_PANEL : WorkbenchTheme.BG_ROW_ALT);
            }

            lbl.setBorder(new EmptyBorder(0, 14, 0, 14));
            lbl.setHorizontalAlignment(column == 3 ? SwingConstants.RIGHT : SwingConstants.LEFT);

            switch (column) {
                case 0 -> {
                    lbl.setFont(highlighted ? WorkbenchTheme.uiBold(12.5f) : WorkbenchTheme.uiRegular(12.5f));
                    lbl.setForeground(onAccent ? WorkbenchTheme.TEXT_ON_SELECTION : WorkbenchTheme.TEXT_PRIMARY);
                }
                case 1, 2 -> {
                    lbl.setFont(WorkbenchTheme.uiRegular(12.0f));
                    lbl.setForeground(onAccent ? WorkbenchTheme.TEXT_ON_SELECTION : WorkbenchTheme.TEXT_MUTED);
                }
                case 3 -> {
                    lbl.setFont(WorkbenchTheme.monoRegular(11.5f));
                    lbl.setForeground(onAccent ? WorkbenchTheme.TEXT_ON_SELECTION : WorkbenchTheme.TEXT_SECONDARY);
                }
            }
            return lbl;
        }
    }

    /**
     * The status bar: what happened last, the running transfer's progress with × to cancel it,
     * "N waiting" for the transfers queued behind it (each can be cancelled, or all), and the
     * inspector's toggle.
     */
    private static final class TransferActivityBar extends JPanel {
        private String statusTitle = "Not connected";
        private String statusDetail = "";
        private boolean isError = false;
        private TransferTelemetry telemetry;
        private boolean inspectorExpanded = false;
        private final JButton toggleBtn;
        private final JButton cancelBtn = new JButton(new CloseIcon());
        private final JButton waitingBtn = WorkbenchTheme.plainText(new JButton());
        private final JPopupMenu queueMenu = new JPopupMenu();
        private List<QueuedTransfer> queue = List.of();
        private LongConsumer onCancel = id -> { };
        private Runnable onCancelAll = () -> { };

        TransferActivityBar(Runnable onToggleInspector) {
            setLayout(new BorderLayout(16, 0));
            setBackground(WorkbenchTheme.BG_TOOLBAR);
            setPreferredSize(new Dimension(1280, 40));
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 1, 0, WorkbenchTheme.BORDER_SUBTLE),
                    new EmptyBorder(5, 16, 5, 16)
            ));

            JComponent statusCanvas = new JComponent() {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    WorkbenchTheme.enableRetinaHints(g2);

                    int w = getWidth();
                    Color accent = isError
                            ? WorkbenchTheme.DANGER_TEXT
                            : (telemetry != null && telemetry.isActive() ? WorkbenchTheme.ACCENT_TEXT : WorkbenchTheme.SUCCESS);

                    // One line: the dot, what happened, and why or how far, in that order.
                    int baseline = (getHeight() + g2.getFontMetrics(WorkbenchTheme.uiBold(12.0f)).getAscent()) / 2 - 1;
                    g2.setColor(accent);
                    g2.fillOval(0, baseline - 8, 8, 8);

                    // Only while something moves: a finished or refused transfer leaves no bar.
                    boolean hasBar = !isError && telemetry != null && telemetry.isActive() && telemetry.totalBytes() > 0;
                    int barW = 200;
                    int barH = 6;
                    int barX = w - barW;
                    int textRight = hasBar ? barX - 16 : w - 12;

                    g2.setFont(WorkbenchTheme.uiBold(12.0f));
                    g2.setColor(isError ? WorkbenchTheme.DANGER_TEXT : WorkbenchTheme.TEXT_PRIMARY);
                    FontMetrics titleMetrics = g2.getFontMetrics();
                    String safeTitle = truncateToWidth(statusTitle, titleMetrics, Math.max(40, textRight - 16));
                    g2.drawString(safeTitle, 16, baseline);

                    int detailX = 16 + titleMetrics.stringWidth(safeTitle) + 12;
                    if (statusDetail != null && !statusDetail.isEmpty() && detailX < textRight - 40) {
                        g2.setFont(WorkbenchTheme.uiRegular(12.0f));
                        g2.setColor(WorkbenchTheme.TEXT_SECONDARY);
                        g2.drawString(truncateToWidth(statusDetail, g2.getFontMetrics(), textRight - detailX), detailX, baseline);
                    }

                    if (hasBar) {
                        int barY = baseline - 4 - barH / 2;
                        g2.setColor(WorkbenchTheme.BG_SUBTLE);
                        g2.fill(new RoundRectangle2D.Float(barX, barY, barW, barH, 6, 6));
                        double ratio = isError ? 1.0 : telemetry.progressRatio();
                        int fillW = (int) Math.round(barW * ratio);
                        if (fillW > 0) {
                            g2.setColor(isError ? WorkbenchTheme.DANGER : WorkbenchTheme.ACCENT);
                            g2.fill(new RoundRectangle2D.Float(barX, barY, Math.max(6, fillW), barH, 6, 6));
                        }
                    }

                    g2.dispose();
                }

                private String truncateToWidth(String text, FontMetrics fm, int maxWidth) {
                    if (text == null || fm.stringWidth(text) <= maxWidth) return text != null ? text : "";
                    String ellipsis = "…";
                    int len = text.length();
                    while (len > 1 && fm.stringWidth(text.substring(0, len) + ellipsis) > maxWidth) {
                        len--;
                    }
                    return text.substring(0, Math.max(1, len)) + ellipsis;
                }
            };

            toggleBtn = new JButton("Protocol Inspector ▴") {
                @Override
                protected void paintComponent(Graphics g) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    WorkbenchTheme.enableRetinaHints(g2);

                    g2.setColor(inspectorExpanded ? WorkbenchTheme.BG_ACCENT_TINT : WorkbenchTheme.BG_SUBTLE);
                    g2.fill(new RoundRectangle2D.Float(0, 2, getWidth(), getHeight() - 4, 7, 7));
                    g2.setColor(inspectorExpanded ? WorkbenchTheme.ACCENT_TEXT : WorkbenchTheme.BORDER_STRONG);
                    g2.draw(new RoundRectangle2D.Float(0.5f, 2.5f, getWidth() - 1, getHeight() - 5, 7, 7));

                    g2.setColor(WorkbenchTheme.TEXT_PRIMARY);
                    String label = inspectorExpanded ? "Hide Inspector ▾" : "Protocol Inspector ▴";
                    g2.setFont(WorkbenchTheme.forText(WorkbenchTheme.uiRegular(11.5f), label));
                    FontMetrics fm = g2.getFontMetrics();
                    int x = (getWidth() - fm.stringWidth(label)) / 2;
                    int y = (getHeight() - fm.getHeight()) / 2 + fm.getAscent();
                    g2.drawString(label, x, y);
                    g2.dispose();
                }
            };
            toggleBtn.setFocusPainted(false);
            toggleBtn.setBorderPainted(false);
            toggleBtn.setContentAreaFilled(false);
            toggleBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            toggleBtn.setPreferredSize(new Dimension(148, 28));
            toggleBtn.setMaximumSize(new Dimension(148, 28));
            toggleBtn.addActionListener(e -> onToggleInspector.run());

            iconButton(cancelBtn, "Cancel", e -> {
                QueuedTransfer now = running();
                if (now != null) onCancel.accept(now.id());
            });
            cancelBtn.setVisible(false);
            waitingBtn.setFont(WorkbenchTheme.uiRegular(11.5f));
            waitingBtn.setForeground(WorkbenchTheme.TEXT_SECONDARY);
            waitingBtn.setContentAreaFilled(false);
            waitingBtn.setBorderPainted(false);
            waitingBtn.setFocusPainted(false);
            waitingBtn.setMargin(new Insets(0, 0, 0, 0));
            waitingBtn.setBorder(new EmptyBorder(0, 0, 0, 0));
            waitingBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            waitingBtn.setToolTipText("Transfers waiting their turn");
            waitingBtn.addActionListener(e -> {
                buildQueueMenu();
                queueMenu.show(waitingBtn, 0, -queueMenu.getPreferredSize().height - 4);
            });
            waitingBtn.setVisible(false);

            JPanel east = new JPanel();
            east.setOpaque(false);
            east.setLayout(new BoxLayout(east, BoxLayout.X_AXIS));
            east.add(cancelBtn);
            east.add(Box.createHorizontalStrut(14));
            east.add(waitingBtn);
            east.add(Box.createHorizontalStrut(14));
            east.add(toggleBtn);
            for (Component c : east.getComponents()) ((JComponent) c).setAlignmentY(0.5f);

            add(statusCanvas, BorderLayout.CENTER);
            add(east, BorderLayout.EAST);
        }

        private QueuedTransfer running() {
            return queue.stream().filter(QueuedTransfer::running).findFirst().orElse(null);
        }

        void setCancelActions(LongConsumer onCancel, Runnable onCancelAll) {
            this.onCancel = onCancel;
            this.onCancelAll = onCancelAll;
        }

        /** The transfers asked for, the one running first. */
        void setQueue(List<QueuedTransfer> transfers) {
            queue = List.copyOf(transfers);
            QueuedTransfer now = running();
            long waiting = queue.stream().filter(t -> !t.running()).count();
            cancelBtn.setVisible(now != null);
            if (now != null) cancelBtn.setToolTipText("Cancel " + (now.command() == portus.workbench.model.Operation.UPLOAD ? "uploading " : "downloading ") + now.filename());
            waitingBtn.setText(waiting + " waiting ▴");
            waitingBtn.setFont(WorkbenchTheme.forText(WorkbenchTheme.uiRegular(11.5f), waitingBtn.getText()));
            waitingBtn.setVisible(waiting > 0);
            if (queueMenu.isVisible()) {
                if (queue.isEmpty()) {
                    queueMenu.setVisible(false);
                } else {
                    buildQueueMenu();
                    queueMenu.pack();
                }
            }
            revalidate();
            repaint();
        }

        /** One row a transfer, the running one first: its direction, its name, and ×. Then Cancel All. */
        private void buildQueueMenu() {
            queueMenu.removeAll();
            JPanel rows = new JPanel(new GridLayout(0, 1, 0, 2));
            rows.setOpaque(false);
            for (QueuedTransfer t : queue) {
                JPanel row = new JPanel(new BorderLayout(8, 0));
                row.setOpaque(false);
                JLabel name = WorkbenchTheme.plainText(new JLabel());
                name.setFont(WorkbenchTheme.uiRegular(12f));
                name.setForeground(t.running() ? WorkbenchTheme.TEXT_PRIMARY : WorkbenchTheme.TEXT_SECONDARY);
                String arrow = t.command() == portus.workbench.model.Operation.UPLOAD ? "→  " : "←  ";
                name.setText(arrow + Breadcrumbs.middle(t.filename(), name.getFontMetrics(name.getFont()), 260));
                name.setToolTipText(t.filename());
                JButton cancel = new JButton(new CloseIcon());
                iconButton(cancel, "Cancel " + t.filename(), e -> onCancel.accept(t.id()));
                row.add(name, BorderLayout.CENTER);
                row.add(cancel, BorderLayout.EAST);
                rows.add(row);
            }
            JButton all = new JButton("Cancel All");
            all.addActionListener(e -> {
                queueMenu.setVisible(false);
                onCancelAll.run();
            });
            JPanel bottom = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            bottom.setOpaque(false);
            bottom.add(all);
            JPanel content = new JPanel(new BorderLayout(0, 10));
            content.setBackground(WorkbenchTheme.BG_ELEVATED);
            content.setBorder(new EmptyBorder(10, 12, 10, 12));
            content.add(rows, BorderLayout.CENTER);
            content.add(bottom, BorderLayout.SOUTH);
            queueMenu.add(content);
        }

        /** The queue's panel, as it will be shown: for checking what it draws. */
        JPopupMenu queueMenu() {
            buildQueueMenu();
            return queueMenu;
        }

        void setStatusText(String title, String detail, boolean isError) {
            this.statusTitle = title;
            this.statusDetail = detail;
            this.isError = isError;
            repaint();
        }

        /** Sets the detail line alone — used when the server endpoint changes. */
        void setStatusDetail(String detail) {
            this.statusDetail = detail;
            repaint();
        }

        void setTelemetry(TransferTelemetry telemetry) {
            this.telemetry = telemetry;
            repaint();
        }

        void setInspectorExpanded(boolean expanded) {
            this.inspectorExpanded = expanded;
            toggleBtn.repaint();
        }
    }
}
