package portus.workbench.ui;

import portus.workbench.model.SharingSettings;

import javax.swing.*;
import java.awt.*;
import java.nio.file.Path;
import java.util.Set;

/**
 * Settings: what This Computer shares and with whom, and the key this device connects with.
 * Changes are written as they are made; there is no Save button to forget. The
 * contents are {@link SettingsPanel}, which tests build without a display.
 */
public final class SettingsWindow extends JDialog {

    /** What the window asks of the app. Questions (passphrases, ports) are the app's to ask. */
    public interface Sharing {
        SharingSettings settings();

        boolean on();

        /** Turns sharing on or off. Asynchronous: {@link #refresh()} is called when it is done. */
        void turn(boolean on);

        /** Home network or this computer only. Restarts the server if it runs. */
        void reach(boolean homeNetwork);

        /** Applies a change to the settings (written at once) and to the running server. Null, or what went wrong. */
        String edit(Edit edit);

        /** What other devices connect to; null while sharing is off. */
        String address();

        /** The server key's fingerprint; null before the key is made. */
        String serverFingerprint();

        Set<String> connected();

        /** Makes a new server key, after asking. Asynchronous: {@link #refresh()} follows. */
        void replaceServerKey();
    }

    public interface Edit {
        void apply(SharingSettings settings) throws Exception;
    }

    /** The key this device connects to other computers with. */
    public interface Keys {
        Path file();

        /** The line another computer adds, or null if not known yet (the key has not been unlocked). */
        String line();

        /** Makes a new key, asking for its name and passphrase. Asynchronous: {@link #refresh()} follows. */
        void make();

        void choose();
    }

    /** "Sharing · 2 devices connected", or "Off". */
    public static String stateText(boolean on, int connected) {
        if (!on) return "Off";
        return "Sharing · " + (connected == 0 ? "no devices connected"
                : connected == 1 ? "1 device connected" : connected + " devices connected");
    }

    private final SettingsPanel panel;

    public SettingsWindow(Frame owner, Sharing sharing, Keys keys) {
        super(owner, "Settings", false);
        panel = new SettingsPanel(sharing, keys);
        setContentPane(panel);
        setDefaultCloseOperation(WindowConstants.HIDE_ON_CLOSE);
        setSize(720, 600);
        setMinimumSize(new Dimension(600, 480));
        setLocationRelativeTo(owner);
    }

    public void showSharing() {
        show(0);
    }

    public void showKeys() {
        show(1);
    }

    private void show(int tab) {
        panel.select(tab);
        panel.refresh();
        setVisible(true);
        toFront();
    }

    public void refresh() {
        panel.refresh();
    }

    public void showProblem(String why) {
        panel.showProblem(why);
    }
}
