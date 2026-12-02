package portus.workbench;

import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.themes.FlatMacDarkLaf;
import com.formdev.flatlaf.themes.FlatMacLightLaf;
import portus.workbench.model.Operation;
import portus.protocol.Failures;
import portus.protocol.tls.Identity;
import portus.protocol.tls.Keygen;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.FrameTap;
import portus.protocol.Names;
import portus.protocol.Client;
import portus.workbench.model.ProtocolEvent;
import portus.workbench.model.SavedServers;
import portus.workbench.model.ProtocolEvent.*;
import portus.workbench.protocol.BundledServer;
import portus.workbench.model.AppData;
import portus.workbench.model.ByteSizes;
import portus.workbench.protocol.Engine;
import portus.workbench.ui.Dialogs;
import portus.workbench.ui.DualFileCommander;
import portus.workbench.ui.DualFileCommander.ServerItem;
import portus.workbench.ui.WireInspectorDrawer;
import portus.workbench.ui.WorkbenchTheme;
import portus.workbench.ui.ServerPicker;
import portus.workbench.ui.SettingsWindow;
import portus.workbench.ui.WorkbenchToolbar;
import portus.workbench.ui.WorkbenchToolbar.Endpoint;

import javax.swing.*;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.prefs.Preferences;

/**
 * The desktop client: two panes of files, the local folder and a share on a server, over
 * TLS 1.3, with the protocol inspector as a drawer underneath.
 *
 * <p>By default it talks to a server it starts itself ({@link BundledServer}), which needs no
 * key from the user. For any other server it connects with a key file made by {@code keygen},
 * asks for its passphrase, and asks once whether to trust the server's key.
 */
public final class WorkbenchApp {

    public static final int WINDOW_WIDTH = 1380;
    public static final int WINDOW_HEIGHT = 840;
    private static final int CONNECT_TIMEOUT_MS = 8_000;
    /** Same node as the inspector drawer, so one file holds the workbench's saved state. */
    private static final Preferences PREFS = AppData.preferences();

    /** Command-line options: {@code --host=<host[:port]>}, {@code --port=<port>}. Neither: the last server used. */
    public record Options(String host, int port) {
    }

    private final JFrame frame;
    private final JPanel rootContainer;
    private final WorkbenchToolbar toolbar;
    private final ServerPicker serverPicker;
    private final DualFileCommander commander;
    private final WireInspectorDrawer inspector;
    private final JSplitPane verticalSplit;
    private final Engine engine;
    private final SharingControl sharing;
    private SettingsWindow settingsWindow;
    /** How the connection being made is protected, for the server panel once it is made. */
    private String pendingSecurity;

    /** The server this application started, once it has; and the lock that starts it only once. */
    private BundledServer bundled;
    private final Object bundledLock = new Object();
    /** The key opened for other servers, kept so that reconnecting does not ask for the passphrase again. */
    private Path openedKeyFile;
    private Identity openedKey;
    private Endpoint endpoint = Endpoint.bundled();
    /** Where to connect once the window is showing, and whether to remember it. */
    private final Endpoint first;
    private final boolean rememberFirst;

    /** True from an operation's result until the listing that follows it, which must not hide it. */
    private boolean resultShowing;
    /** Replace questions waiting while another is open: a modal dialog would otherwise open the next on top of it. */
    private final java.util.ArrayDeque<ReplaceNeeded> replaceQuestions = new java.util.ArrayDeque<>();
    private boolean askingToReplace;
    private boolean inspectorExpanded = false;
    private int savedDrawerHeight = WireInspectorDrawer.savedDrawerHeight(355);

    public WorkbenchApp(Options options) {
        Path saved = savedLocalFolder();
        engine = new Engine(saved != null && Files.isDirectory(saved) ? saved : null, SwingUtilities::invokeLater);

        toolbar = new WorkbenchToolbar();
        serverPicker = new ServerPicker(this::serverPicked);
        serverPicker.setOnForget(this::forgetServer);
        serverPicker.setSaved(savedServers());

        serverPicker.setBundledFolder(AppData::bundledServerFolder, this::moveServerFolder);

        commander = new DualFileCommander(
                this::upload,
                this::download,
                this::renameRemote,
                this::toggleInspectorDrawer
        );
        commander.setOnShareSelected(engine::selectShare);
        commander.setLocalActions(this::chooseLocalFolder, this::closeLocalFolder, this::openSubfolder, this::openEnclosingFolder);
        commander.setOnOpenLocalPath(this::openLocalFolder);
        commander.setOnFilesDropped(this::uploadFiles);
        commander.setOnServerItemsDropped(this::downloadItems);
        commander.setServerActions(engine::openServerFolder, this::moveRemote);
        commander.setServerButtons(this::newRemoteFolder, this::moveSelectedRemote, this::deleteSelectedRemote);
        commander.setLocalMenuActions(this::renameSelectedLocal, this::deleteSelectedLocal, this::newLocalFolder, Engine.canUseTrash());
        commander.setCancelActions(engine::cancelTransfer, engine::cancelAllTransfers);
        commander.setServerChip(serverPicker);
        commander.setTransferActions(this::uploadSelected, this::downloadSelected);
        commander.setRefreshActions(engine::refreshLocal, engine::refresh);

        inspector = new WireInspectorDrawer();
        inspector.setVisible(false);

        rootContainer = new JPanel(new BorderLayout(0, 0));
        rootContainer.setBackground(WorkbenchTheme.BG_WINDOW);
        rootContainer.add(toolbar, BorderLayout.NORTH);

        verticalSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, commander, inspector);
        verticalSplit.setContinuousLayout(true);
        verticalSplit.setBorder(null);
        verticalSplit.setDividerSize(0);
        verticalSplit.setResizeWeight(1.0);
        verticalSplit.setBackground(WorkbenchTheme.BG_WINDOW);
        verticalSplit.addPropertyChangeListener(JSplitPane.DIVIDER_LOCATION_PROPERTY, evt -> {
            if (inspectorExpanded) {
                int totalH = verticalSplit.getHeight();
                if (evt.getNewValue() instanceof Integer loc && totalH > loc && loc > 0) {
                    savedDrawerHeight = Math.max(260, totalH - loc);
                    WireInspectorDrawer.rememberDrawerHeight(savedDrawerHeight);
                }
            }
        });
        rootContainer.add(verticalSplit, BorderLayout.CENTER);

        frame = new JFrame("Portus");
        configureMacOSWindowChrome(frame);
        configureApplicationIcon(frame);
        // Closing the window quits, after asking if sharing would cut someone off.
        frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosing(java.awt.event.WindowEvent e) {
                if (confirmQuit()) quit();
            }
        });
        frame.setContentPane(rootContainer);
        frame.setJMenuBar(buildMenuBar());
        frame.setSize(WINDOW_WIDTH, WINDOW_HEIGHT);
        frame.setMinimumSize(new Dimension(860, 560)); // two panes of 360 and the strip between them, with room for their path bars
        frame.setLocationRelativeTo(null);

        sharing = new SharingControl(frame, PREFS, this::sharingChanged, this::sharingRefreshed);
        Runtime.getRuntime().addShutdownHook(new Thread(sharing::stopForQuit, "sharing-stop"));
        configureDesktopHandlers();
        new Timer(1_000, e -> showSharingStatus()).start();

        registerKeyboardShortcuts();
        engine.addListener(this::onProtocolEvent);

        // The last local folder, read off the Swing thread; none (or a missing one) shows Choose Folder….
        engine.refreshLocal();
        // Back from Finder or another application: what changed in the folder there is shown.
        frame.addWindowFocusListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowGainedFocus(java.awt.event.WindowEvent e) {
                engine.refreshLocal();
            }
        });

        // The command line's server, or the one used last, or the bundled one.
        // A lone --port means "this machine, that port": a server started separately here.
        if (options.host() != null) {
            first = new Endpoint(options.host(), options.port() > 0 ? options.port() : WorkbenchToolbar.DEFAULT_PORT);
            rememberFirst = true;
        } else if (options.port() > 0) {
            first = new Endpoint("127.0.0.1", options.port());
            rememberFirst = true;
        } else {
            first = savedEndpoint();
            rememberFirst = false;
        }
        serverPicker.setEndpoint(first.toString(), nameOf(first));
        commander.setRemoteEndpoint(first.toString());
    }

    // ------------------------------------------------------------------ choosing a server

    /**
     * Points the application at a server. For the bundled server this starts it if need be. For
     * any other, this client's key is needed first: the file is asked for if none is remembered,
     * then its passphrase, and only then is anything sent.
     */
    public void connectTo(Endpoint target, boolean remember) {
        endpoint = target;
        serverPicker.setEndpoint(target.toString(), nameOf(target));
        serverPicker.setConnectionStatus("Connecting…", WorkbenchTheme.ACCENT_TEXT);
        commander.setRemoteEndpoint(target.toString());
        commander.updateBanner("Connecting to " + target + "…", "", false);
        inspector.setServerEndpoint(target.toString());
        if (remember) rememberEndpoint(target);

        if (target.isBundled()) {
            Thread.ofVirtual().start(() -> {
                try {
                    Engine.Link link = bundledLink();
                    SwingUtilities.invokeLater(() -> {
                        if (!endpoint.equals(target)) return;
                        pendingSecurity = link.security();
                        engine.connectTo(link);
                    });
                } catch (IOException | RuntimeException e) {
                    SwingUtilities.invokeLater(() -> connectionFailed("The bundled server could not be started: " + Failures.describe(e)));
                }
            });
            return;
        }

        Path keyFile = savedKeyFile();
        if (keyFile == null) {
            int choice = Dialogs.askMakeOrChooseKey(frame, target.toString());
            if (choice == 0) {
                makeKey(() -> connectTo(target, false));
                return;
            }
            keyFile = choice == 1 ? Dialogs.chooseKeyFile(frame, null) : null;
            if (keyFile == null) {
                connectionFailed("A key is needed to connect to " + target + " (Settings, This Device's Key)");
                return;
            }
        }
        Identity ready = keyFile.equals(openedKeyFile) ? openedKey : null;
        char[] passphrase = null;
        if (ready == null) {
            try {
                // The wrong file is said before a passphrase is asked for, and isn't remembered.
                Identity.requireKeyFile(keyFile);
                Identity.requirePrivate(keyFile, "key file");
            } catch (IOException e) {
                if (keyFile.equals(savedKeyFile())) forgetKeyFile();
                connectionFailed(Failures.describe(e));
                Dialogs.showWrongKeyFile(frame, Failures.describe(e));
                return;
            }
            passphrase = Dialogs.askPassphrase(frame, keyFile);
            if (passphrase == null) {
                connectionFailed("The key was not unlocked; nothing was sent to " + target);
                return;
            }
        }
        Path chosen = keyFile;
        char[] typed = passphrase;
        Thread.ofVirtual().start(() -> {
            try {
                // Unlocking is slow on purpose (ADR-0002), so it is not done on the Swing thread.
                Identity key = ready != null ? ready : Identity.load(chosen, typed);
                SwingUtilities.invokeLater(() -> {
                    openedKeyFile = chosen;
                    openedKey = key;
                    rememberKeyFile(chosen);
                    rememberKeyLine(chosen, key);
                    if (endpoint.equals(target)) {
                        RemoteLink link = new RemoteLink(target, key);
                        pendingSecurity = null;
                        currentRemote = link;
                        engine.connectTo(link);
                    }
                });
            } catch (IOException | RuntimeException e) {
                SwingUtilities.invokeLater(() -> connectionFailed(Failures.describe(e)));
            } finally {
                if (typed != null) Arrays.fill(typed, '\0');
            }
        });
    }

    private Engine.Link bundledLink() throws IOException {
        portus.workbench.protocol.SharingServer shared = sharing.server();
        if (shared != null) return shared.link();
        synchronized (bundledLock) {
            if (bundled == null) {
                Path folder = AppData.bundledServerFolder();
                Files.createDirectories(folder);
                bundled = new BundledServer(folder, line -> { });
            }
            return bundled.link();
        }
    }

    private void connectionFailed(String why) {
        engine.connectTo(null);
        serverPicker.setConnectionStatus("Not connected", WorkbenchTheme.DANGER_TEXT);
        commander.updateBanner("Not connected", why, true);
    }

    /**
     * Another server, reached with the user's key. The server's key is checked against the
     * file of known servers the command-line client also uses; one never seen before is put
     * to the user, and one that has changed ends the connection with nothing sent.
     */
    /** The other server connected to last, for its line in the server panel. */
    private volatile RemoteLink currentRemote;

    private final class RemoteLink implements Engine.Link {
        private final Endpoint target;
        private final Identity key;
        private final KnownServers known = new KnownServers(KnownServers.defaultFile());
        private final AtomicBoolean changedKeyShown = new AtomicBoolean();
        private boolean established;

        RemoteLink(Endpoint target, Identity key) {
            this.target = target;
            this.key = key;
        }

        @Override
        public Client connect(FrameTap tap) throws IOException {
            // Until one connection has succeeded, one at a time: the question about an
            // unknown key is then asked once, not once for every connection of the pool.
            synchronized (this) {
                if (!established) {
                    Client first = open(tap);
                    established = true;
                    return first;
                }
            }
            return open(tap);
        }

        private Client open(FrameTap tap) throws IOException {
            try {
                return TlsClient.connect(target.host(), target.port(), key, known, this::askAboutNewKey, CONNECT_TIMEOUT_MS, tap);
            } catch (TlsClient.ServerKeyChangedException changed) {
                if (changedKeyShown.compareAndSet(false, true)) {
                    String said = Dialogs.keyChangedText(target.host() + ":" + target.port(), changed.expected, changed.presented);
                    SwingUtilities.invokeLater(() -> Dialogs.showKeyChanged(frame, said));
                }
                throw new IOException("the server's key has changed; nothing was sent");
            }
        }

        /** Called during the TLS handshake, on the connecting thread: the question is put on the Swing thread. */
        private boolean askAboutNewKey(String host, int port, String fingerprint) {
            boolean[] trusted = {false};
            try {
                SwingUtilities.invokeAndWait(() -> trusted[0] = Dialogs.confirmFirstContact(frame, host, port, fingerprint));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (java.lang.reflect.InvocationTargetException e) {
                return false;
            }
            return trusted[0];
        }

        @Override
        public String host() {
            return target.host();
        }

        @Override
        public int port() {
            return target.port();
        }

        @Override
        public boolean local() {
            return false;
        }

        @Override
        public String security() {
            String server;
            try {
                server = known.fingerprintOf(target.host(), target.port());
            } catch (IOException e) {
                server = null;
            }
            return "Encrypted with TLS 1.3. Server key " + (server == null ? "checked" : server + ", the one trusted on first connection")
                    + ". This device's key: " + key.fingerprint() + ".";
        }
    }

    // ------------------------------------------------------------------ window

    private static void configureMacOSWindowChrome(JFrame window) {
        JRootPane root = window.getRootPane();
        root.putClientProperty("apple.awt.fullWindowContent", Boolean.TRUE);
        root.putClientProperty("apple.awt.transparentTitleBar", Boolean.TRUE);
        root.putClientProperty("apple.awt.windowTitleVisible", Boolean.FALSE);
        root.putClientProperty("FlatLaf.macOS.windowButtonsSpacing", "medium");
    }

    private static void configureApplicationIcon(JFrame window) {
        try {
            BufferedImage icon = WorkbenchTheme.createAppIconImage();
            window.setIconImages(WorkbenchTheme.appIconImages()); // Windows picks 16 and 32 for the title bar and taskbar
            if (Taskbar.isTaskbarSupported()) {
                Taskbar taskbar = Taskbar.getTaskbar();
                if (taskbar.isSupported(Taskbar.Feature.ICON_IMAGE)) {
                    taskbar.setIconImage(icon);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    private JMenuBar buildMenuBar() {
        JMenuBar menuBar = new JMenuBar();
        int meta = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();

        JMenu fileMenu = new JMenu("File");
        JMenuItem openFolderItem = new JMenuItem("Open Folder…");
        openFolderItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_O, meta));
        openFolderItem.addActionListener(e -> chooseLocalFolder());

        JMenuItem closeFolderItem = new JMenuItem("Close Folder");
        closeFolderItem.addActionListener(e -> closeLocalFolder());

        JMenuItem uploadFilesItem = new JMenuItem("Upload Files…");
        uploadFilesItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_U, meta | KeyEvent.SHIFT_DOWN_MASK));
        uploadFilesItem.addActionListener(e -> chooseFilesToUpload());

        JMenuItem refreshItem = new JMenuItem("Refresh");
        refreshItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_R, meta));
        refreshItem.addActionListener(e -> {
            engine.refreshLocal();
            engine.refresh();
        });

        JMenuItem uploadItem = new JMenuItem("Upload Selected");
        uploadItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_U, meta));
        uploadItem.addActionListener(e -> uploadSelected());

        JMenuItem downloadItem = new JMenuItem("Download Selected");
        downloadItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_D, meta));
        downloadItem.addActionListener(e -> downloadSelected());

        JMenuItem cancelItem = new JMenuItem("Cancel All Transfers");
        cancelItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_PERIOD, meta));
        cancelItem.addActionListener(e -> engine.cancelAllTransfers());

        JMenuItem renameItem = new JMenuItem("Rename…");
        renameItem.addActionListener(e -> renameSelected());

        JMenuItem deleteItem = new JMenuItem("Delete…");
        deleteItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_BACK_SPACE, meta));
        deleteItem.addActionListener(e -> deleteSelected());

        JMenuItem newFolderItem = new JMenuItem("New Folder…");
        newFolderItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_N, meta | KeyEvent.SHIFT_DOWN_MASK));
        newFolderItem.addActionListener(e -> {
            if (commander.isClientPaneFocused()) newLocalFolder();
            else newRemoteFolder();
        });

        JMenuItem moveItem = new JMenuItem("Move To…");
        moveItem.addActionListener(e -> moveSelectedRemote());

        JMenuItem moveServerFolderItem = new JMenuItem("Move This Computer's Server Folder…");
        moveServerFolderItem.addActionListener(e -> moveServerFolder());

        JMenuItem connectItem = new JMenuItem("Connect to Server…");
        connectItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_K, meta));
        connectItem.addActionListener(e -> serverPicker.open());

        JMenuItem keyItem = new JMenuItem("Choose Key File...");
        keyItem.addActionListener(e -> chooseKeyFile());

        JMenuItem settingsItem = new JMenuItem("Settings…");
        settingsItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_COMMA, meta));
        settingsItem.addActionListener(e -> settings().showSharing());

        fileMenu.add(connectItem);
        fileMenu.addSeparator();
        fileMenu.add(openFolderItem);
        fileMenu.add(closeFolderItem);
        fileMenu.add(uploadFilesItem);
        fileMenu.addSeparator();
        fileMenu.add(refreshItem);
        fileMenu.addSeparator();
        fileMenu.add(uploadItem);
        fileMenu.add(downloadItem);
        fileMenu.add(cancelItem);
        fileMenu.addSeparator();
        fileMenu.add(newFolderItem);
        fileMenu.add(renameItem);
        fileMenu.add(moveItem);
        fileMenu.add(deleteItem);
        fileMenu.addSeparator();
        fileMenu.add(keyItem);
        fileMenu.add(moveServerFolderItem);
        if (!macPreferencesMenu()) {
            fileMenu.addSeparator();
            fileMenu.add(settingsItem);
            JMenuItem quitItem = new JMenuItem("Quit");
            quitItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_Q, meta));
            quitItem.addActionListener(e -> {
                if (confirmQuit()) quit();
            });
            fileMenu.add(quitItem);
        }

        JMenu viewMenu = new JMenu("View");
        JMenuItem toggleInspectorItem = new JMenuItem("Toggle Protocol Inspector");
        toggleInspectorItem.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_I, meta));
        toggleInspectorItem.addActionListener(e -> toggleInspectorDrawer());
        viewMenu.add(toggleInspectorItem);
        viewMenu.addSeparator();

        JMenu themeMenu = new JMenu("Theme");
        ButtonGroup themes = new ButtonGroup();
        for (WorkbenchTheme.Mode mode : WorkbenchTheme.Mode.values()) {
            JRadioButtonMenuItem item = new JRadioButtonMenuItem(mode.label, mode == WorkbenchTheme.mode());
            item.addActionListener(e -> changeAppearance(mode, WorkbenchTheme.accent()));
            themes.add(item);
            themeMenu.add(item);
        }
        JMenu accentMenu = new JMenu("Accent Color");
        ButtonGroup accents = new ButtonGroup();
        java.util.Map<WorkbenchTheme.Accent, JRadioButtonMenuItem> accentItems = new java.util.EnumMap<>(WorkbenchTheme.Accent.class);
        for (WorkbenchTheme.Accent accent : WorkbenchTheme.Accent.values()) {
            JRadioButtonMenuItem item = new JRadioButtonMenuItem(accent.label, accent == WorkbenchTheme.accent());
            if (accent == WorkbenchTheme.Accent.CUSTOM) {
                accentMenu.addSeparator();
                item.addActionListener(e -> {
                    WorkbenchTheme.Accent before = WorkbenchTheme.accent();
                    Color picked = JColorChooser.showDialog(frame, "Accent Color", new Color(WorkbenchTheme.customChosen()));
                    if (picked == null) {
                        accentItems.get(before).setSelected(true);
                        return;
                    }
                    WorkbenchTheme.useCustom(picked.getRGB());
                    changeAppearance(WorkbenchTheme.mode(), WorkbenchTheme.Accent.CUSTOM);
                });
            } else {
                item.addActionListener(e -> changeAppearance(WorkbenchTheme.mode(), accent));
            }
            accentItems.put(accent, item);
            accents.add(item);
            accentMenu.add(item);
        }
        viewMenu.add(themeMenu);
        viewMenu.add(accentMenu);

        JMenu helpMenu = new JMenu("Help");
        JMenuItem report = new JMenuItem("Report a Problem…");
        report.addActionListener(e -> reportAProblem());
        helpMenu.add(report);

        menuBar.add(fileMenu);
        menuBar.add(viewMenu);
        menuBar.add(helpMenu);
        return menuBar;
    }

    /** Where problems and suggestions go: the project's issues on GitHub. */
    static final String REPORT_A_PROBLEM = "https://github.com/ReesBomgardner/Portus-File-Transfer/issues/new/choose";

    /** Opens the issue form in the browser; where there is none, shows the address to copy. */
    private void reportAProblem() {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(java.net.URI.create(REPORT_A_PROBLEM));
                return;
            }
        } catch (IOException | RuntimeException ignored) {
            // shown below instead
        }
        Dialogs.showFailure(frame, "Report a Problem", "Open this address in a browser:\n" + REPORT_A_PROBLEM);
    }

    private void registerKeyboardShortcuts() {
        InputMap im = rootContainer.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW);
        ActionMap am = rootContainer.getActionMap();
        int meta = Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        im.put(KeyStroke.getKeyStroke(KeyEvent.VK_I, meta), "toggle_inspector");
        am.put("toggle_inspector", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                toggleInspectorDrawer();
            }
        });
    }

    public void toggleInspectorDrawer() {
        setInspectorExpanded(!inspectorExpanded);
    }

    /**
     * Expands or collapses the bottom Protocol Inspector drawer inside the existing window
     * bounds so fullscreen and tiled macOS spaces never leave unpainted black space.
     */
    public void setInspectorExpanded(boolean expanded) {
        this.inspectorExpanded = expanded;
        if (expanded) {
            inspector.setVisible(true);
            verticalSplit.setDividerSize(4);
            commander.setInspectorExpanded(true);
            int totalH = verticalSplit.getHeight();
            if (totalH <= 0) {
                totalH = WINDOW_HEIGHT - WorkbenchToolbar.TOOLBAR_HEIGHT;
            }
            verticalSplit.setDividerLocation(Math.max(220, totalH - savedDrawerHeight));
        } else {
            int currentLoc = verticalSplit.getDividerLocation();
            if (currentLoc > 0 && verticalSplit.getHeight() > currentLoc) {
                savedDrawerHeight = Math.max(260, verticalSplit.getHeight() - currentLoc);
            }
            verticalSplit.setDividerSize(0);
            inspector.setVisible(false);
            commander.setInspectorExpanded(false);
        }
        rootContainer.revalidate();
        rootContainer.repaint();
        if (frame.isShowing()) {
            frame.getRootPane().revalidate();
            frame.getRootPane().repaint();
        }
    }

    private void changeAppearance(WorkbenchTheme.Mode mode, WorkbenchTheme.Accent accent) {
        applyAppearance(mode, accent);
        rememberAppearance(mode, accent);
        FlatLaf.updateUI();
        for (Window window : Window.getWindows()) window.repaint();
    }

    /**
     * Sets the tokens and the look and feel to a theme and accent. FlatLaf's own controls (menus,
     * fields, dialogs) take the accent through {@code @accentColor}; everything the workbench
     * paints itself reads the tokens.
     */
    static void applyAppearance(WorkbenchTheme.Mode mode, WorkbenchTheme.Accent accent) {
        WorkbenchTheme.use(mode, accent);
        try {
            FlatLaf.setGlobalExtraDefaults(java.util.Map.of("@accentColor", String.format("#%06X", accent.solid(mode))));
            if (mode == WorkbenchTheme.Mode.LIGHT) FlatMacLightLaf.setup();
            else FlatMacDarkLaf.setup();
            UIManager.put("Table.showHorizontalLines", Boolean.FALSE);
            UIManager.put("ScrollBar.width", 10);
        } catch (Throwable ignored) {
            // without FlatLaf the workbench still runs, in Swing's own look
        }
    }

    // ------------------------------------------------------------------ what the user asks for

    /** The local rows selected, files and folders, into the server folder shown. */
    private void uploadSelected() {
        Path local = engine.localFolder();
        List<FileEntry> rows = commander.selectedClientEntries();
        if (local == null || rows.isEmpty()) return;
        commander.setClientPaneFocused(true);
        engine.uploadFiles(rows.stream().filter(e -> Engine.isPlainFileName(e.name())).map(e -> local.resolve(e.name())).toList(),
                commander.serverFolder());
    }

    /** A file of the local pane, double-clicked or Enter. */
    private void upload(String filename) {
        engine.upload(filename, false);
    }

    /** Files and folders from anywhere (Upload Files…), into the server folder shown. */
    private void uploadFiles(List<Path> paths) {
        uploadFiles(paths, commander.serverFolder());
    }

    /** Files and folders dropped on the server pane: into the folder shown, or the folder row they were dropped on. */
    private void uploadFiles(List<Path> paths, String folder) {
        engine.uploadFiles(paths, folder);
    }

    private void chooseFilesToUpload() {
        Path start = engine.localFolder() != null && Files.isDirectory(engine.localFolder()) ? engine.localFolder() : null;
        List<Path> chosen = Dialogs.chooseFilesToUpload(frame, start);
        if (!chosen.isEmpty()) uploadFiles(chosen);
    }

    /** The server rows selected, files and folders, into the local folder. */
    private void downloadSelected() {
        List<FileEntry> rows = commander.selectedServerEntries();
        if (rows.isEmpty()) return;
        commander.setClientPaneFocused(false);
        String folder = commander.serverFolder();
        downloadItems(rows.stream().map(e -> new ServerItem(Names.join(folder, e.name()), e.isFolder())).toList(), null);
    }

    /** A server file, double-clicked or Enter. */
    private void download(String filename) {
        downloadItems(List.of(new ServerItem(Names.join(commander.serverFolder(), filename), false)), null);
    }

    /**
     * Server files and folders into {@code into}, the open local folder or a folder in it (null
     * for the open one). A download needs somewhere to go: with no local folder open, one is
     * asked for first. Each item is its own transfer in the queue.
     */
    private void downloadItems(List<ServerItem> items, Path into) {
        if (engine.localFolder() == null || !Files.isDirectory(engine.localFolder())) {
            if (!chooseLocalFolder()) return;
            into = null;
        }
        Path target = into == null || into.equals(engine.localFolder()) ? null : into;
        for (ServerItem item : items) {
            if (item.folder()) engine.downloadFolder(item.path(), target);
            else engine.download(item.path(), target, false);
        }
    }

    // ------------------------------------------------------------------ folders on the server

    private void newRemoteFolder() {
        String typed = Dialogs.askFolderName(frame);
        if (typed == null || typed.isBlank()) return;
        String name = typed.trim();
        if (!Engine.isPlainFileName(name)) {
            commander.updateBanner("Couldn't make the folder", "A folder name can't contain \"/\" or be \".\" or \"..\"", true);
            return;
        }
        commander.setClientPaneFocused(false);
        commander.selectAfterRefresh(true, name);
        engine.mkdirRemote(Names.join(commander.serverFolder(), name));
    }

    private void moveSelectedRemote() {
        List<FileEntry> rows = commander.selectedServerEntries();
        if (rows.isEmpty()) return;
        String folder = commander.serverFolder();
        List<String> from = rows.stream().map(e -> Names.join(folder, e.name())).toList();
        String share = engine.selectedShare();
        String into = Dialogs.chooseServerFolder(frame, share == null ? "" : share, folder, from, engine::remoteFolders);
        if (into != null) moveRemote(from, into);
    }

    /** Moves files and folders of the share (paths) into a folder of it (a path): Move To…, or a drag onto a folder. */
    private void moveRemote(List<String> from, String intoFolder) {
        List<String> moving = from.stream().filter(path -> !intoFolder.equals(Names.parentPath(path))).toList();
        if (!moving.isEmpty()) engine.moveRemote(moving, intoFolder);
    }

    // ------------------------------------------------------------------ the local folder

    /** The folder closed last in this run: where the picker starts after Close Folder. */
    private Path closedLocalFolder;

    /** Asks for a local folder and opens it. False if the user cancelled. */
    private boolean chooseLocalFolder() {
        Path hint = engine.localFolder() != null ? engine.localFolder() : closedLocalFolder != null ? closedLocalFolder : savedLocalFolder();
        Path chosen = Dialogs.chooseFolder(frame, nearestExisting(hint));
        if (chosen == null || !Files.isDirectory(chosen)) return false;
        openLocalFolder(chosen);
        return true;
    }

    /** Back to the view with nothing open; the next start shows it too. */
    private void closeLocalFolder() {
        if (engine.localFolder() == null) return;
        closedLocalFolder = engine.localFolder();
        engine.setLocalFolder(null);
        forgetLocalFolder();
    }

    private void openSubfolder(String name) {
        Path folder = engine.localFolder();
        if (folder == null || !Engine.isPlainFileName(name)) return;
        openLocalFolder(folder.resolve(name));
    }

    private void openEnclosingFolder() {
        Path folder = engine.localFolder();
        if (folder != null && folder.getParent() != null) openLocalFolder(folder.getParent());
    }

    private void openLocalFolder(Path folder) {
        Path absolute = folder.toAbsolutePath().normalize();
        engine.setLocalFolder(absolute);
        rememberLocalFolder(absolute);
    }

    /** The folder itself, or the nearest folder above it that still exists; the home folder when there is none. */
    static Path nearestExisting(Path folder) {
        for (Path at = folder; at != null; at = at.getParent()) {
            if (Files.isDirectory(at)) return at;
        }
        return Path.of(System.getProperty("user.home"));
    }

    /** Rename… on the pane in use: one item at a time. */
    private void renameSelected() {
        if (commander.isClientPaneFocused()) {
            renameSelectedLocal();
            return;
        }
        List<FileEntry> rows = commander.selectedServerEntries();
        if (rows.size() > 1) commander.updateBanner("Select one item to rename", "", false);
        else if (rows.size() == 1) renameRemote(rows.get(0).name());
    }

    private void renameSelectedLocal() {
        List<FileEntry> rows = commander.selectedClientEntries();
        if (rows.size() > 1) commander.updateBanner("Select one item to rename", "", false);
        else if (rows.size() == 1) renameLocal(rows.get(0).name());
    }

    /** Delete… (⌘⌫) on the pane in use, of every row selected there. */
    private void deleteSelected() {
        if (commander.isClientPaneFocused()) deleteSelectedLocal();
        else deleteSelectedRemote();
    }

    /** To the Trash where there is one; deleted for good, after saying so, where there is none. */
    private void deleteSelectedLocal() {
        Path folder = engine.localFolder();
        List<FileEntry> rows = commander.selectedClientEntries();
        if (folder == null || rows.isEmpty()) return;
        List<String> names = rows.stream().map(FileEntry::name).toList();
        boolean trash = Engine.canUseTrash();
        if (!Dialogs.confirmDeleteLocal(frame, names, rows.stream().anyMatch(FileEntry::isFolder), trash, folder.toString())) return;
        Thread.ofVirtual().start(() -> {
            List<String> failed = engine.deleteLocal(names);
            SwingUtilities.invokeLater(() -> commander.updateBanner(failed.isEmpty()
                    ? (trash ? "Moved to the Trash: " : "Deleted: ") + itemsNamed(names)
                    : "Couldn't remove " + itemsNamed(failed), "", !failed.isEmpty()));
            engine.refreshLocal();
        });
    }

    private static String itemsNamed(List<String> names) {
        return names.size() == 1 ? names.get(0) : names.size() + " items";
    }

    /** Server rows waiting for their folders to be counted before the question is asked. */
    private record PendingDelete(List<String> paths, java.util.Set<String> folders, List<FileEntry> rows) {
    }

    private PendingDelete pendingDelete;

    /**
     * Deletes the server rows selected. With folders among them, what they hold is counted first,
     * so that the question says what goes with them (this removes files on the server, possibly
     * another machine).
     */
    private void deleteSelectedRemote() {
        List<FileEntry> rows = commander.selectedServerEntries();
        if (rows.isEmpty()) return;
        String folder = commander.serverFolder();
        List<String> paths = rows.stream().map(e -> Names.join(folder, e.name())).toList();
        java.util.Set<String> folders = new java.util.LinkedHashSet<>();
        for (FileEntry e : rows) if (e.isFolder()) folders.add(Names.join(folder, e.name()));
        if (!folders.isEmpty()) {
            pendingDelete = new PendingDelete(paths, folders, rows);
            commander.updateBanner("Looking inside " + (folders.size() == 1 ? Names.lastSegment(folders.iterator().next()) : folders.size() + " folders") + "…", "", false);
            engine.countRemote(List.copyOf(folders));
            return;
        }
        String where = "the server (" + endpoint + ")";
        boolean yes = rows.size() == 1
                ? Dialogs.confirmDelete(frame, rows.get(0).name(), where)
                : Dialogs.confirmDeleteItems(frame, rows.stream().map(FileEntry::name).toList(), false, 0, 0, 0, where);
        if (yes) engine.deleteRemote(paths, folders);
    }

    /** The count asked for by {@link #deleteSelectedRemote} has come: the question, then the delete. */
    private void folderCounted(FolderCounted counted) {
        PendingDelete pending = pendingDelete;
        if (pending == null || !pending.folders().equals(new java.util.LinkedHashSet<>(counted.paths()))) return;
        pendingDelete = null;
        commander.updateBanner("", "", false);
        String where = "the server (" + endpoint + ")";
        boolean yes;
        if (pending.paths().size() == 1) {
            yes = Dialogs.confirmDeleteFolder(frame, Names.lastSegment(counted.path()), counted.files(), counted.folders(), counted.bytes(), where);
        } else {
            long files = counted.files(), bytes = counted.bytes();
            for (FileEntry e : pending.rows()) {
                if (!e.isFolder()) {
                    files++;
                    bytes += Math.max(0, e.sizeBytes());
                }
            }
            yes = Dialogs.confirmDeleteItems(frame, pending.rows().stream().map(FileEntry::name).toList(), true,
                    files, counted.folders() + pending.folders().size(), bytes, where);
        }
        if (yes) engine.deleteRemote(pending.paths(), pending.folders());
    }

    /** A new folder in the local folder shown. */
    private void newLocalFolder() {
        if (engine.localFolder() == null) return;
        String typed = Dialogs.askFolderName(frame);
        if (typed == null || typed.isBlank()) return;
        String name = typed.trim();
        if (!Engine.isPlainFileName(name)) {
            commander.updateBanner("Couldn't make the folder", "A folder name can't contain \"/\" or be \".\" or \"..\"", true);
            return;
        }
        commander.setClientPaneFocused(true);
        Thread.ofVirtual().start(() -> {
            boolean ok = engine.mkdirLocal(name);
            SwingUtilities.invokeLater(() -> {
                commander.updateBanner(ok ? "New folder finished: " + name : "Couldn't make the folder " + name,
                        ok ? "" : "\"" + name + "\" may already exist", !ok);
                if (ok) commander.selectAfterRefresh(false, name);
            });
            engine.refreshLocal();
        });
    }

    private void renameLocal(String oldName) {
        String typed = Dialogs.askNewName(frame, oldName);
        if (typed == null || typed.isBlank() || typed.trim().equals(oldName)) return;
        String target = typed.trim();
        if (!Engine.isPlainFileName(target)) {
            commander.updateBanner("Couldn't rename " + oldName, "A file name can't contain \"/\" or be \".\" or \"..\"", true);
            return;
        }
        Thread.ofVirtual().start(() -> {
            boolean ok = engine.renameLocal(oldName, target);
            SwingUtilities.invokeLater(() -> commander.updateBanner(
                    ok ? "Renamed " + oldName + " to " + target : "Couldn't rename " + oldName,
                    ok ? "" : "\"" + target + "\" may already exist", !ok));
            if (ok) commander.selectAfterRefresh(false, target);
            engine.refreshLocal();
        });
    }

    private void renameRemote(String oldName) {
        String typed = Dialogs.askNewName(frame, oldName);
        if (typed == null || typed.isBlank() || typed.trim().equals(oldName)) return;
        String name = typed.trim();
        if (!Engine.isPlainFileName(name)) {
            commander.updateBanner("Couldn't rename " + oldName, "A name can't contain \"/\": to put it in another folder, use Move To…", true);
            return;
        }
        String folder = commander.serverFolder();
        engine.renameRemote(Names.join(folder, oldName), Names.join(folder, name), false);
    }

    /**
     * Moves the folder this computer's own server serves, and remembers where it went. The
     * server is stopped while its files move and started again on the new folder. Only that
     * server: a server someone runs keeps its shares where its portus.conf says.
     */
    private void moveServerFolder() {
        if (sharing.on()) {
            commander.updateBanner("The server folder can't move while it is shared", "Turn sharing off in Settings first", true);
            return;
        }
        if (engine.isTransferActive()) {
            commander.updateBanner("The server folder can't move during a transfer", "Try again when it has finished", true);
            return;
        }
        Path from = AppData.bundledServerFolder();
        Path chosen = Dialogs.chooseFolder(frame, nearestExisting(from.getParent()));
        if (chosen == null) return;
        Path to = chosen.toAbsolutePath().normalize();
        if (to.equals(from)) return;
        if (to.startsWith(from) || from.startsWith(to)) {
            commander.updateBanner("Choose a folder outside the server folder", "and not one that holds it", true);
            return;
        }
        boolean empty;
        try (var entries = Files.list(to)) {
            empty = entries.findAny().isEmpty();
        } catch (IOException e) {
            empty = false;
        }
        if (!empty) {
            commander.updateBanner("Choose an empty folder", to + " has files in it already", true);
            return;
        }
        if (!Dialogs.confirmMoveServerFolder(frame, from, to)) return;
        commander.updateBanner("Moving the server folder…", to.toString(), false);
        boolean showing = endpoint.isBundled();
        if (showing) engine.connectTo(null);
        Thread.ofVirtual().start(() -> {
            String outcome;
            boolean failed = false;
            synchronized (bundledLock) {
                if (bundled != null) {
                    bundled.close();
                    bundled = null;
                }
                try {
                    if (Files.isDirectory(from)) AppData.moveFolderContents(from, to);
                    else Files.createDirectories(to);
                    AppData.rememberBundledServerFolder(to);
                    SwingUtilities.invokeLater(sharing::folderMoved);
                    try {
                        if (!from.equals(AppData.defaultBundledServerFolder())) Files.deleteIfExists(from);
                    } catch (IOException notEmpty) {
                        // something arrived meanwhile: left where it is
                    }
                    outcome = "The server folder is now " + to;
                } catch (IOException | RuntimeException e) {
                    failed = true;
                    outcome = "Nothing was moved: " + Failures.describe(e);
                }
            }
            String said = outcome;
            boolean bad = failed;
            SwingUtilities.invokeLater(() -> {
                if (showing && endpoint.isBundled()) connectTo(Endpoint.bundled(), false);
                commander.updateBanner(bad ? "The server folder was not moved" : "Server folder moved", said, bad);
            });
        });
    }

    /** File ▸ Key File…: the file is checked when chosen, and a wrong one is said at once and not kept. */
    private void chooseKeyFile() {
        Path chosen = Dialogs.chooseKeyFile(frame, savedKeyFile());
        if (chosen == null) return;
        try {
            Identity.requireKeyFile(chosen);
            Identity.requirePrivate(chosen, "key file");
        } catch (IOException e) {
            Dialogs.showWrongKeyFile(frame, Failures.describe(e));
            return;
        }
        rememberKeyFile(chosen);
        openedKeyFile = null;
        openedKey = null;
        if (!endpoint.isBundled()) connectTo(endpoint, false);
    }

    // ------------------------------------------------------------------ sharing and settings

    private SettingsWindow settings() {
        if (settingsWindow == null) settingsWindow = new SettingsWindow(frame, sharing, new DeviceKey());
        return settingsWindow;
    }

    /** Sharing started or stopped: This Computer is now the shared server, or the private one again. */
    private void sharingChanged() {
        synchronized (bundledLock) {
            if (bundled != null) {
                bundled.close();
                bundled = null;
            }
        }
        if (endpoint.isBundled()) connectTo(Endpoint.bundled(), false);
        showSharingStatus();
    }

    private void sharingRefreshed() {
        if (settingsWindow != null) settingsWindow.refresh();
        showSharingStatus();
    }

    /** The shared folders' change count last seen: another device's upload shows without a Refresh. */
    private long changesSeen;

    /** "Sharing · 1 device connected · 192.168.4.34:3443" in the title bar; nothing while off. */
    private void showSharingStatus() {
        portus.workbench.protocol.SharingServer shared = sharing.server();
        if (shared != null) {
            long changes = shared.changesMade();
            if (changes != changesSeen) {
                changesSeen = changes;
                if (endpoint.isBundled() && serverPicker.isConnected() && !engine.isTransferActive()) engine.refresh();
            }
        }
        if (!sharing.on()) {
            toolbar.setSharingStatus("", null);
            return;
        }
        toolbar.setSharingStatus(SettingsWindow.stateText(true, sharing.devicesConnected()) + " · " + sharing.address(),
                () -> settings().showSharing());
    }

    /** True to quit: always, unless sharing is on and someone would be cut off and the user says no. */
    private boolean confirmQuit() {
        int devices = sharing.devicesConnected();
        int transfers = sharing.transfersRunning();
        if (devices == 0 && transfers == 0) return true;
        return Dialogs.confirmQuit(frame, devices, transfers);
    }

    /** Stops sharing (closing every device's connection, on record in the audit log), then exits. */
    private void quit() {
        frame.setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        sharing.stopForQuit();
        System.exit(0);
    }

    /** On macOS: Settings… in the application menu, and Quit there asks as closing the window does. */
    private void configureDesktopHandlers() {
        if (!Desktop.isDesktopSupported()) return;
        Desktop desktop = Desktop.getDesktop();
        if (desktop.isSupported(Desktop.Action.APP_PREFERENCES)) {
            desktop.setPreferencesHandler(e -> settings().showSharing());
        }
        if (desktop.isSupported(Desktop.Action.APP_QUIT_HANDLER)) {
            desktop.setQuitHandler((e, response) -> {
                if (confirmQuit()) {
                    sharing.stopForQuit();
                    response.performQuit();
                } else {
                    response.cancelQuit();
                }
            });
        }
    }

    /** True where the system's application menu has Settings… and Quit (macOS): the File menu then doesn't. */
    private static boolean macPreferencesMenu() {
        return Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.APP_PREFERENCES);
    }

    /** This device's key, for Settings: the file, its line for another computer, and making or choosing one. */
    private final class DeviceKey implements SettingsWindow.Keys {
        @Override
        public Path file() {
            return savedKeyFile();
        }

        @Override
        public String line() {
            Path file = savedKeyFile();
            if (file == null || PREFS == null) return null;
            try {
                return file.toAbsolutePath().toString().equals(PREFS.get("key.lineFile", "")) ? PREFS.get("key.line", null) : null;
            } catch (RuntimeException e) {
                return null;
            }
        }

        @Override
        public void make() {
            makeKey(() -> {
            });
        }

        @Override
        public void choose() {
            chooseKeyFile();
        }
    }

    /**
     * Makes a key for this device in the app's data folder, asking for its name and passphrase,
     * and uses it from now on; then runs {@code next}. The key file is never overwritten: a
     * name already taken gets a number.
     */
    private void makeKey(Runnable next) {
        Dialogs.NewKey asked = Dialogs.askNewKey(frame, suggestedKeyName());
        if (asked == null) {
            connectionFailedIfRemote("No key was made");
            return;
        }
        commander.updateBanner("Making a key…", "", false);
        Thread.ofVirtual().start(() -> {
            try {
                Path folder = Files.createDirectories(AppData.home().resolve("keys"));
                Path file = folder.resolve(asked.name() + ".p12");
                for (int n = 2; Files.exists(file); n++) file = folder.resolve(asked.name() + "-" + n + ".p12");
                Identity made = Keygen.create(file, asked.passphrase(), asked.name());
                Path madeFile = file;
                SwingUtilities.invokeLater(() -> {
                    rememberKeyFile(madeFile);
                    openedKeyFile = madeFile;
                    openedKey = made;
                    rememberKeyLine(madeFile, made, asked.name());
                    commander.updateBanner("Key made", madeFile.toString(), false);
                    if (settingsWindow != null) settingsWindow.refresh();
                    next.run();
                });
            } catch (IOException | RuntimeException e) {
                SwingUtilities.invokeLater(() -> {
                    connectionFailedIfRemote("No key was made");
                    Dialogs.showFailure(frame, "Make a Key", Failures.describe(e));
                });
            } finally {
                Arrays.fill(asked.passphrase(), '\0');
            }
        });
    }

    private void connectionFailedIfRemote(String why) {
        if (!endpoint.isBundled()) connectionFailed(why);
    }

    /** This computer's name as a key name: "Reess-MacBook-Air", or "this-device". */
    private static String suggestedKeyName() {
        String host;
        try {
            host = java.net.InetAddress.getLocalHost().getHostName();
        } catch (IOException | RuntimeException e) {
            host = "";
        }
        int dot = host.indexOf('.');
        if (dot > 0) host = host.substring(0, dot);
        host = host.replaceAll("[^A-Za-z0-9._-]", "-");
        return host.isEmpty() || host.length() > 64 ? "this-device" : host;
    }

    /** The line another computer adds for this key, kept so Settings can show it without unlocking the key again. */
    private static void rememberKeyLine(Path file, Identity key) {
        String stem = file.getFileName().toString().replaceFirst("\\.p12$", "").replaceAll("[^A-Za-z0-9._-]", "-");
        rememberKeyLine(file, key, stem.isEmpty() || stem.length() > 64 ? "this-device" : stem);
    }

    private static void rememberKeyLine(Path file, Identity key, String name) {
        if (PREFS == null) return;
        try {
            PREFS.put("key.lineFile", file.toAbsolutePath().toString());
            PREFS.put("key.line", Keygen.authorizedKeysLine(key, name));
        } catch (RuntimeException ignored) {
        }
    }

    // ------------------------------------------------------------------ what the engine reports

    private void onProtocolEvent(ProtocolEvent event) {
        switch (event) {
            case Connected c -> {
                serverAnswered();
                RemoteLink remote = currentRemote;
                serverPicker.setSecurity(endpoint.isBundled() ? pendingSecurity
                        : remote != null && remote.target.equals(endpoint) ? remote.security() : null);
                serverPicker.setConnectionStatus("Connected", WorkbenchTheme.SUCCESS_TEXT);
            }
            case FrameSent fs -> inspector.appendFrame(fs.frame(), false);
            case FrameReceived fr -> inspector.appendFrame(fr.frame(), false);
            case ChunkProgress cp -> {
                TransferTelemetry t = cp.telemetry();
                commander.updateTelemetry(t);
                commander.updateBanner(
                        (t.command() == Operation.DOWNLOAD ? "Downloading " : "Uploading ") + t.filename(),
                        String.format("%s / %s (%d%%)", ByteSizes.format(t.bytesTransferred()),
                                ByteSizes.format(t.totalBytes()), t.progressPercent()),
                        false);
            }
            case SharesListed listed -> commander.setShares(listed.shares().stream().map(ShareInfo::name).toList(), listed.selected());
            case DirectorySynced ds -> {
                commander.showServerFolder(ds.serverFolder());
                localFolderShown(ds.chosenFolder(), ds.clientFolder(), ds.clientFiles());
                commander.showServer(ds.serverFiles());
            }
            case LocalListed listed -> localFolderShown(listed.chosenFolder(), listed.folder(), listed.entries());
            case ReplaceNeeded ask -> {
                replaceQuestions.add(ask);
                askNextReplaceQuestion();
            }
            case FolderCounted counted -> folderCounted(counted);
            case TransfersQueued queued -> commander.setTransferQueue(queued.transfers());
            case TransferCancelled cancelled -> {
                commander.updateTelemetry(null);
                resultShowing = true;
                commander.updateBanner(verb(cancelled.command()) + " cancelled" + named(cancelled.filename()), cancelled.note(), false);
            }
            case Refused refused -> {
                serverPicker.setConnectionStatus(refused.connectionClosed() ? "Not connected" : "Connected",
                        refused.connectionClosed() ? WorkbenchTheme.DANGER_TEXT : WorkbenchTheme.SUCCESS_TEXT);
                commander.updateBanner(verb(refused.command()) + " refused" + named(refused.targetFilename()), refused.explanation(), true);
            }
            case LocalError le -> {
                if (le.command() == Operation.LIST) serverPicker.setConnectionStatus("Not connected", WorkbenchTheme.DANGER_TEXT);
                commander.updateBanner(verb(le.command()) + " failed" + named(le.targetFilename()), firstLine(le.diagnosticMessage()), true);
            }
            case TransferCompleted tc -> {
                serverPicker.setConnectionStatus("Connected", WorkbenchTheme.SUCCESS_TEXT);
                switch (tc.command()) {
                    case DOWNLOAD -> commander.selectAfterRefresh(false, tc.filename());
                    case UPLOAD, RENAME, MKDIR -> commander.selectAfterRefresh(true, tc.filename());
                    default -> { }
                }
                if (tc.command() == Operation.LIST) {
                    // The listing that follows an operation leaves that operation's result showing.
                    if (!resultShowing) commander.updateBanner("Connected to " + endpoint, "", false);
                    resultShowing = false;
                } else {
                    resultShowing = true;
                    boolean transfer = tc.command() == Operation.UPLOAD || tc.command() == Operation.DOWNLOAD;
                    commander.updateBanner(
                            verb(tc.command()) + " finished" + named(tc.filename()),
                            (transfer ? ByteSizes.format(tc.totalBytes()) + " in " + tc.durationMs() + " ms" : "")
                                    + (tc.note() == null ? "" : (transfer ? "  ·  " : "") + tc.note()),
                            false);
                }
            }
        }
    }

    /** One question at a time; the next is asked when this one is answered. */
    private void askNextReplaceQuestion() {
        if (askingToReplace) return;
        ReplaceNeeded ask = replaceQuestions.poll();
        if (ask == null) return;
        askingToReplace = true;
        try {
            boolean onServer = ask.command() != Operation.DOWNLOAD;
            String shown = onServer ? ask.filename() : Names.lastSegment(ask.filename());
            if (!Dialogs.confirmReplace(frame, shown, onServer)) {
                commander.updateBanner("Nothing was replaced", shown, false);
            } else {
                switch (ask.command()) {
                    case UPLOAD -> {
                        if (ask.source() != null) engine.uploadFile(ask.source(), ask.filename(), true);
                        else engine.upload(ask.filename(), true);
                    }
                    case DOWNLOAD -> engine.download(ask.filename(), ask.source(), true);
                    case RENAME -> engine.renameRemote(ask.renameFrom(), ask.filename(), true);
                    default -> { }
                }
            }
        } finally {
            askingToReplace = false;
        }
        if (!replaceQuestions.isEmpty()) SwingUtilities.invokeLater(this::askNextReplaceQuestion);
    }

    /**
     * Shows the local folder as an event read it. An event read before another folder was chosen
     * is left out: the new folder's own listing follows it. A folder that has gone (deleted,
     * renamed, a drive removed) is said once, and Choose Folder… is shown.
     */
    private void localFolderShown(Path chosen, Path shown, List<FileEntry> entries) {
        if (!Objects.equals(chosen, engine.localFolder())) return;
        commander.showLocal(shown, entries);
        boolean gone = shown == null && chosen != null;
        if (gone && !localFolderGoneSaid) {
            commander.updateBanner("The local folder is no longer there", chosen.toString(), true);
        }
        localFolderGoneSaid = gone;
    }

    private boolean localFolderGoneSaid;

    private static String verb(Operation command) {
        return switch (command) {
            case LIST -> "Listing";
            case UPLOAD -> "Upload";
            case DOWNLOAD -> "Download";
            case RENAME -> "Rename";
            case DELETE -> "Delete";
            case MKDIR -> "New folder";
        };
    }

    private static String named(String filename) {
        return filename == null || filename.isEmpty() ? "" : ": " + filename;
    }

    /** The status bar has one line; what follows the first is shown where there is room for it. */
    private static String firstLine(String message) {
        int end = message.indexOf('\n');
        return end < 0 ? message : message.substring(0, end);
    }

    // ------------------------------------------------------------------ what is remembered

    /** The server used last, or the bundled one. */
    private static Endpoint savedEndpoint() {
        if (PREFS == null) return Endpoint.bundled();
        try {
            String host = PREFS.get("server.host", "");
            int port = PREFS.getInt("server.port", 0);
            return host.isEmpty() || port < 1 || port > 65535 ? Endpoint.bundled() : new Endpoint(host, port);
        } catch (RuntimeException e) {
            return Endpoint.bundled();
        }
    }

    // ------------------------------------------------------------------ servers by name

    /** The name typed for a server being connected to: saved with it once it answers. */
    private String pendingName;

    /**
     * A server picked in the server panel, with the name typed for it (null: picked from the
     * list, keep its name). The server already connected, with only its name changed, is
     * renamed without connecting again.
     */
    private void serverPicked(Endpoint target, String name) {
        boolean connected = serverPicker.isConnected();
        if (!target.isBundled() && target.equals(endpoint) && connected && name != null) {
            List<SavedServers.Saved> servers = savedServers();
            saveServers(SavedServers.at(servers, target.host(), target.port()) == null
                    ? SavedServers.used(servers, target.host(), target.port(), name)
                    : SavedServers.renamed(servers, target.host(), target.port(), name));
            serverPicker.setEndpoint(target.toString(), nameOf(target));
            return;
        }
        pendingName = name;
        connectTo(target, true);
    }

    /** Removes a saved server, and its saved key with it: connecting again asks about its key as the first time did. */
    private void forgetServer(SavedServers.Saved server) {
        saveServers(SavedServers.forgotten(savedServers(), server.host(), server.port()));
        try {
            new KnownServers(KnownServers.defaultFile()).forget(server.host(), server.port());
        } catch (IOException e) {
            commander.updateBanner("The server's saved key could not be removed", Failures.describe(e), true);
        }
        if (!endpoint.isBundled() && endpoint.host().equalsIgnoreCase(server.host()) && endpoint.port() == server.port()) {
            serverPicker.setEndpoint(endpoint.toString(), "");
        }
    }

    /** The server just connected to goes first in the list, with the name typed for it if any. */
    private void serverAnswered() {
        if (endpoint.isBundled()) return;
        saveServers(SavedServers.used(savedServers(), endpoint.host(), endpoint.port(), pendingName));
        pendingName = null;
        serverPicker.setEndpoint(endpoint.toString(), nameOf(endpoint));
    }

    /** The name the user gave a server; "" for none, and for This Computer. */
    private static String nameOf(Endpoint target) {
        if (target.isBundled()) return "";
        SavedServers.Saved s = SavedServers.at(savedServers(), target.host(), target.port());
        return s == null ? "" : s.name();
    }

    /** The servers used before, most recent first. */
    static List<SavedServers.Saved> savedServers() {
        if (PREFS == null) return List.of();
        try {
            return SavedServers.parse(PREFS.get("servers", ""));
        } catch (RuntimeException e) {
            return List.of();
        }
    }

    private void saveServers(List<SavedServers.Saved> servers) {
        serverPicker.setSaved(servers);
        if (PREFS == null) return;
        try {
            PREFS.put("servers", SavedServers.format(servers));
        } catch (RuntimeException ignored) {
        }
    }

    private static void rememberEndpoint(Endpoint target) {
        if (PREFS == null) return;
        try {
            PREFS.put("server.host", target.isBundled() ? "" : target.host());
            PREFS.putInt("server.port", target.port());
        } catch (RuntimeException ignored) {
        }
    }

    /** The local folder opened last, whether or not it still exists; null if none was. */
    static Path savedLocalFolder() {
        if (PREFS == null) return null;
        try {
            String saved = PREFS.get("local.folder", "");
            return saved.isEmpty() ? null : Path.of(saved);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void forgetLocalFolder() {
        if (PREFS == null) return;
        try {
            PREFS.remove("local.folder");
        } catch (RuntimeException ignored) {
        }
    }

    private static void rememberLocalFolder(Path folder) {
        if (PREFS == null) return;
        try {
            PREFS.put("local.folder", folder.toString());
        } catch (RuntimeException ignored) {
        }
    }

    /** Where the key file is, never what is in it or what unlocks it. */
    private static Path savedKeyFile() {
        if (PREFS == null) return null;
        try {
            String saved = PREFS.get("key.file", "");
            return saved.isEmpty() ? null : Path.of(saved);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void forgetKeyFile() {
        if (PREFS == null) return;
        try {
            PREFS.remove("key.file");
        } catch (RuntimeException ignored) {
        }
    }

    private static void rememberKeyFile(Path file) {
        if (PREFS == null) return;
        try {
            PREFS.put("key.file", file.toAbsolutePath().toString());
        } catch (RuntimeException ignored) {
        }
    }

    /** The theme and accent chosen last; the dark theme and blue the first time. */
    static WorkbenchTheme.Mode savedMode() {
        try {
            return PREFS == null ? WorkbenchTheme.Mode.DARK : WorkbenchTheme.Mode.valueOf(PREFS.get("appearance.theme", "DARK"));
        } catch (RuntimeException e) {
            return WorkbenchTheme.Mode.DARK;
        }
    }

    /** The accent chosen last. A custom one is made legible again from the colour chosen. */
    static WorkbenchTheme.Accent savedAccent() {
        try {
            if (PREFS == null) return WorkbenchTheme.Accent.BLUE;
            WorkbenchTheme.Accent accent = WorkbenchTheme.Accent.valueOf(PREFS.get("appearance.accent", "BLUE"));
            if (accent == WorkbenchTheme.Accent.CUSTOM) {
                WorkbenchTheme.useCustom(Integer.parseInt(PREFS.get("appearance.customAccent", "").replace("#", ""), 16));
            }
            return accent;
        } catch (RuntimeException e) {
            return WorkbenchTheme.Accent.BLUE;
        }
    }

    private static void rememberAppearance(WorkbenchTheme.Mode mode, WorkbenchTheme.Accent accent) {
        if (PREFS == null) return;
        try {
            PREFS.put("appearance.theme", mode.name());
            PREFS.put("appearance.accent", accent.name());
            if (accent == WorkbenchTheme.Accent.CUSTOM) {
                PREFS.put("appearance.customAccent", String.format("#%06X", WorkbenchTheme.customChosen()));
            }
        } catch (RuntimeException ignored) {
        }
    }

    // ------------------------------------------------------------------ starting

    /**
     * Reads the command line. {@code --host} takes a host or {@code host:port}; {@code --port}
     * overrides the port. Throws {@link IllegalArgumentException}, with a message worth printing.
     */
    public static Options parseArguments(String[] args) {
        String host = null;
        int port = -1;
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (arg.startsWith("--host=") || arg.equals("--host")) {
                String value = arg.startsWith("--host=") ? arg.substring("--host=".length()) : (i + 1 < args.length ? args[++i] : "");
                Endpoint parsed = WorkbenchToolbar.parseEndpoint(value);
                if (parsed.isBundled()) continue;
                host = parsed.host();
                if (port < 0) port = parsed.port();
            } else if (arg.startsWith("--port=") || arg.equals("--port")) {
                String value = arg.startsWith("--port=") ? arg.substring("--port=".length()) : (i + 1 < args.length ? args[++i] : "");
                port = WorkbenchToolbar.parseEndpoint("host:" + value.trim()).port();
            } else {
                throw new IllegalArgumentException("unknown option " + arg);
            }
        }
        return new Options(host, port);
    }

    /**
     * Shows the window, then connects. In that order: connecting to a server other than the
     * bundled one asks for a passphrase, and a question with no window behind it is a question
     * about nothing.
     */
    public void showWindow() {
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowOpened(java.awt.event.WindowEvent e) {
                commander.focusLocal(); // not the address field, which would select its text for the first key to replace
            }
        });
        frame.setVisible(true);
        SwingUtilities.invokeLater(() -> {
            connectTo(first, rememberFirst);
            sharing.resume(); // asks for the server key's passphrase if sharing was on
        });
    }

    /**
     * The text-smoothing properties to set before the first window. None on Windows: Java reads
     * the desktop's ClearType setting there, and "on" replaces it with plain grey smoothing,
     * which makes text look thin. Elsewhere, as before: macOS has no ClearType, and Linux may not tell Java.
     */
    public static java.util.Map<String, String> textAntialiasing(String osName) {
        if (osName.toLowerCase(java.util.Locale.ROOT).contains("win")) return java.util.Map.of();
        return java.util.Map.of("awt.useSystemAAFontSettings", "on", "swing.aatext", "true");
    }

    public static void main(String[] args) {
        System.setProperty("apple.awt.application.name", "Portus");
        // The native parts of the window (its buttons, the menu bar's menus) take the theme
        // chosen when the application starts; a change made while it runs reaches them at the
        // next start.
        WorkbenchTheme.Mode mode = savedMode();
        System.setProperty("apple.awt.application.appearance",
                mode == WorkbenchTheme.Mode.LIGHT ? "NSAppearanceNameAqua" : "NSAppearanceNameDarkAqua");
        System.setProperty("apple.laf.useScreenMenuBar", "true");
        textAntialiasing(System.getProperty("os.name", "")).forEach(System::setProperty);

        Options options;
        try {
            options = parseArguments(args);
        } catch (IllegalArgumentException e) {
            System.err.println(Failures.describe(e));
            System.err.println("Usage: WorkbenchApp [--host=<host[:port]>] [--port=<port>]");
            System.exit(2);
            return;
        }

        SwingUtilities.invokeLater(() -> {
            applyAppearance(mode, savedAccent());
            new WorkbenchApp(options).showWindow();
        });
    }
}
