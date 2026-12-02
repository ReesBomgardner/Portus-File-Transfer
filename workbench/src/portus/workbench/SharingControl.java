package portus.workbench;

import portus.protocol.Failures;
import portus.protocol.tls.Identity;
import portus.protocol.tls.Keygen;
import portus.workbench.model.AppData;
import portus.workbench.model.SharingSettings;
import portus.workbench.protocol.SharingServer;
import portus.workbench.ui.Dialogs;
import portus.workbench.ui.SettingsWindow;

import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Set;
import java.util.prefs.Preferences;

/**
 * Turns This Computer's sharing on and off, and keeps what the window shows of it current.
 * The server key's passphrase is asked for each time sharing is turned on and
 * forgotten once the key is unlocked; the unlocked key is kept in memory while sharing is on,
 * so a change of port or reach restarts the server without asking again.
 *
 * <p>Runs on the Swing thread, except unlocking keys and starting and stopping the server,
 * which are slow and go to a thread of their own.
 */
final class SharingControl implements SettingsWindow.Sharing {
    private static final String ON = "sharing.on";

    private final JFrame frame;
    private final Preferences prefs;
    /** Called on the Swing thread when sharing starts or stops: the app reconnects This Computer. */
    private final Runnable changed;
    private final Runnable refresh;
    private SharingSettings settings;
    private String loadProblem;
    private volatile SharingServer server;
    private Identity key;
    private String knownFingerprint;
    private boolean busy;

    SharingControl(JFrame frame, Preferences prefs, Runnable changed, Runnable refresh) {
        this.frame = frame;
        this.prefs = prefs;
        this.changed = changed;
        this.refresh = refresh;
        reload();
    }

    private void reload() {
        try {
            settings = SharingSettings.load(SharingSettings.defaultFolder(), AppData.bundledServerFolder());
            loadProblem = null;
        } catch (IOException | RuntimeException e) {
            loadProblem = "The sharing settings could not be read: " + Failures.describe(e);
            try {
                settings = SharingSettings.load(Files.createTempDirectory("portus-sharing-unreadable"), AppData.bundledServerFolder());
            } catch (IOException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    /** Sharing was on when the app last quit: asks for the passphrase to turn it on again. */
    void resume() {
        if (prefs != null && prefs.getBoolean(ON, false)) turn(true);
    }

    /** The server the app connects to as This Computer, or null when sharing is off. */
    SharingServer server() {
        return server;
    }

    int devicesConnected() {
        SharingServer s = server;
        return s == null ? 0 : s.devicesConnected().size();
    }

    int transfersRunning() {
        SharingServer s = server;
        return s == null ? 0 : s.transfersRunning();
    }

    /** Stops sharing now, on this thread: for quitting. */
    void stopForQuit() {
        SharingServer s = server;
        server = null;
        if (s != null) s.close();
    }

    // ------------------------------------------------------------------ SettingsWindow.Sharing

    @Override
    public SharingSettings settings() {
        return settings;
    }

    @Override
    public boolean on() {
        return server != null;
    }

    @Override
    public void turn(boolean on) {
        if (busy || on == on()) {
            refresh.run();
            return;
        }
        if (loadProblem != null) {
            failed(loadProblem);
            return;
        }
        if (on) start();
        else stop();
    }

    @Override
    public void reach(boolean homeNetwork) {
        String why = edit(s -> s.setReach(homeNetwork, s.port()));
        if (why != null || server == null) return;
        restart();
    }

    @Override
    public String edit(SettingsWindow.Edit edit) {
        try {
            edit.apply(settings);
        } catch (Exception e) {
            return Failures.describe(e);
        } finally {
            SharingServer s = server;
            if (s != null) s.reload();
        }
        return null;
    }

    @Override
    public String address() {
        SharingServer s = server;
        return s == null ? null : s.address();
    }

    @Override
    public String serverFingerprint() {
        SharingServer s = server;
        if (s != null) return s.fingerprint();
        if (knownFingerprint == null && prefs != null) knownFingerprint = prefs.get("sharing.fingerprint", null);
        return Files.exists(settings.serverKey()) ? knownFingerprint : null;
    }

    @Override
    public Set<String> connected() {
        SharingServer s = server;
        return s == null ? Set.of() : s.devicesConnected();
    }

    /** This Computer's folder moved: the first shared folder moves with it. */
    void folderMoved() {
        edit(s -> s.setFirstFolder(AppData.bundledServerFolder()));
    }

    // ------------------------------------------------------------------ starting and stopping

    private void start() {
        boolean making = !Files.exists(settings.serverKey());
        char[] passphrase = making
                ? Dialogs.askNewPassphrase(frame, Dialogs.serverPassphraseMessage(true), "Turn On Sharing")
                : Dialogs.askPassphrase(frame, Dialogs.serverPassphraseMessage(false), "Turn On Sharing");
        if (passphrase == null) {
            remember(false);
            refresh.run();
            return;
        }
        String why = edit(s -> s.setFirstFolder(AppData.bundledServerFolder())); // also writes the files the first time
        if (why != null) {
            Arrays.fill(passphrase, '\0');
            failed(why);
            return;
        }
        busy = true;
        Thread.ofVirtual().start(() -> {
            try {
                Identity unlocked = making
                        ? Keygen.create(settings.serverKey(), passphrase, "server")
                        : Identity.load(settings.serverKey(), passphrase);
                SwingUtilities.invokeLater(() -> {
                    key = unlocked;
                    knownFingerprint = unlocked.fingerprint();
                    if (prefs != null) prefs.put("sharing.fingerprint", knownFingerprint);
                    launch();
                });
            } catch (IOException | RuntimeException e) {
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    failed((making ? "The server key could not be made: " : "The server key could not be unlocked: ") + Failures.describe(e));
                });
            } finally {
                Arrays.fill(passphrase, '\0');
            }
        });
    }

    /** Starts the server with the key already unlocked; asks about another port if this one is taken. */
    private void launch() {
        busy = true;
        Identity unlocked = key;
        SharingSettings current = settings;
        Thread.ofVirtual().start(() -> {
            try {
                SharingServer started = SharingServer.start(current, unlocked, line -> { });
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    server = started;
                    remember(true);
                    changed.run();
                    refresh.run();
                });
            } catch (SharingServer.PortTaken taken) {
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    if (Dialogs.askOtherPort(frame, taken.port, taken.free)
                            && edit(s -> s.setReach(s.homeNetwork(), taken.free)) == null) {
                        launch();
                    } else {
                        key = null;
                        remember(false);
                        refresh.run();
                    }
                });
            } catch (IOException | RuntimeException e) {
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    key = null;
                    failed("Sharing could not start: " + Failures.describe(e));
                });
            }
        });
    }

    private void stop() {
        SharingServer s = server;
        server = null;
        key = null;
        remember(false);
        busy = true;
        changed.run(); // This Computer goes back to the app's private server at once
        Thread.ofVirtual().start(() -> {
            s.close();
            SwingUtilities.invokeLater(() -> {
                busy = false;
                refresh.run();
            });
        });
    }

    /**
     * A new server key, for a forgotten passphrase or a key that may have been copied. Asks
     * first, since every device is refused until it accepts the new key; then asks for the new
     * key's passphrase. If sharing is on, it goes on with the new key.
     */
    @Override
    public void replaceServerKey() {
        if (busy) return;
        if (!Dialogs.confirmReplaceServerKey(frame)) return;
        char[] passphrase = Dialogs.askNewPassphrase(frame, Dialogs.serverPassphraseMessage(true), "Replace Server Key");
        if (passphrase == null) return;
        busy = true;
        SharingSettings current = settings;
        Thread.ofVirtual().start(() -> {
            try {
                Identity fresh = SharingServer.replaceServerKey(current, passphrase);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    knownFingerprint = fresh.fingerprint();
                    if (prefs != null) prefs.put("sharing.fingerprint", knownFingerprint);
                    if (server != null) {
                        key = fresh;
                        restart();
                    } else {
                        refresh.run();
                    }
                });
            } catch (IOException | RuntimeException e) {
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    Dialogs.showFailure(frame, "Replace Server Key", "The new key could not be made: " + Failures.describe(e));
                    refresh.run();
                });
            } finally {
                Arrays.fill(passphrase, '\0');
            }
        });
    }

    /** The reach or port changed: the listener moves, with the key still unlocked. */
    private void restart() {
        SharingServer s = server;
        server = null;
        busy = true;
        changed.run();
        Thread.ofVirtual().start(() -> {
            s.close();
            SwingUtilities.invokeLater(this::launch);
        });
    }

    private void failed(String why) {
        remember(false);
        refresh.run();
        Dialogs.showFailure(frame, "Sharing", why);
    }

    private void remember(boolean on) {
        if (prefs == null) return;
        try {
            prefs.putBoolean(ON, on);
        } catch (IllegalStateException ignored) {
            // the settings store is gone: sharing starts off next time
        }
    }
}
