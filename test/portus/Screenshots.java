package portus;

import portus.workbench.WorkbenchApp;
import portus.workbench.ui.WorkbenchToolbar;

import javax.swing.JFrame;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JRootPane;
import javax.swing.MenuElement;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.Window;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.prefs.Preferences;

/**
 * The README's screenshots, taken from the running workbench: it is started against its
 * bundled server and driven through its own menus, and its window is painted to PNG files at
 * twice its size. Run by {@code make screenshots}.
 *
 * <p>It never touches the user's own files or settings: the workbench is pointed at a data
 * folder and a preferences node of its own for the run (see {@code AppData}), and both are
 * removed afterwards. The local folder shown holds the sample files made here.
 */
public final class Screenshots {
    private static final String NODE = "portus-workbench-screenshots";

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: Screenshots <folder to write to>");
            System.exit(2);
        }
        Path out = Path.of(args[0]).toAbsolutePath();
        Files.createDirectories(out);
        Path home = Files.createTempDirectory("portus-screenshots");
        Path samples = Files.createDirectories(home.resolve("Documents"));
        Files.writeString(samples.resolve("notes.txt"), "Meeting notes\n");
        Files.write(samples.resolve("photo.jpg"), new byte[300 * 1024]);
        Files.write(samples.resolve("report.pdf"), new byte[1200 * 1024]);
        // Before the workbench's classes are loaded: they read these once.
        System.setProperty("portus.workbench.home", home.toString());
        System.setProperty("portus.workbench.preferences", NODE);
        // The local path then reads ~/Documents, not a temporary folder. Preferences stay where
        // they were (on Linux they follow user.home unless told otherwise; macOS keeps its own).
        System.setProperty("java.util.prefs.userRoot", System.getProperty("user.home"));
        System.setProperty("user.home", home.toString());
        Path served = portus.workbench.model.AppData.bundledServerFolder();
        Files.createDirectories(served.resolve("Photos").resolve("2026"));
        Files.write(served.resolve("Photos").resolve("beach.jpg"), new byte[800 * 1024]);

        Preferences prefs = Preferences.userRoot().node(NODE);
        int status = 1;
        try {
            prefs.clear();
            prefs.put("server.host", "");                  // the bundled server
            prefs.put("appearance.theme", "DARK");
            prefs.put("appearance.accent", "BLUE");
            prefs.put("local.folder", samples.toString());
            prefs.flush();

            WorkbenchApp.main(new String[0]);
            JFrame frame = awaitWindow(20_000);
            onSwing(() -> {
                for (WorkbenchToolbar toolbar : find(frame, WorkbenchToolbar.class)) toolbar.setPaintOffscreenTrafficLights(true);
            });
            awaitFile(served, 20_000);
            Thread.sleep(2_000);

            menu(frame, "Upload Selected");
            awaitFile(served.resolve("notes.txt"), 20_000);
            Thread.sleep(1_500);
            shoot(frame, out.resolve("files.png"));

            menu(frame, "Toggle Protocol Inspector");
            Thread.sleep(1_000);
            shoot(frame, out.resolve("inspector.png"));

            menu(frame, "Light");
            Thread.sleep(1_000);
            shoot(frame, out.resolve("light.png"));
            status = 0;
        } finally {
            prefs.removeNode();
            prefs.flush();
            try (var paths = Files.walk(home)) {
                paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
            System.out.println(status == 0 ? "screenshots written to " + out : "screenshots failed");
            System.exit(status);
        }
    }

    private static JFrame awaitWindow(long ms) throws Exception {
        long end = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < end) {
            for (Window w : Window.getWindows()) if (w instanceof JFrame f && f.isShowing()) return f;
            Thread.sleep(100);
        }
        throw new IllegalStateException("the workbench window did not appear");
    }

    private static void awaitFile(Path path, long ms) throws Exception {
        long end = System.currentTimeMillis() + ms;
        while (!Files.exists(path)) {
            if (System.currentTimeMillis() > end) throw new IllegalStateException(path + " did not appear");
            Thread.sleep(100);
        }
    }

    /** Chooses a menu item, as the user would. */
    private static void menu(JFrame frame, String text) throws Exception {
        onSwing(() -> {
            if (!choose(frame.getJMenuBar(), text)) throw new IllegalStateException("no menu item \"" + text + "\"");
        });
    }

    private static boolean choose(MenuElement element, String text) {
        for (MenuElement child : element.getSubElements()) {
            if (child instanceof JMenuItem item && !(child instanceof JMenu) && text.equals(item.getText())) {
                item.doClick();
                return true;
            }
            if (choose(child, text)) return true;
        }
        return false;
    }

    private static void shoot(JFrame frame, Path file) throws Exception {
        onSwing(() -> {
            // A still image of a field with its text selected, or its cursor, reads as a mistake.
            for (javax.swing.JTextField field : find(frame, javax.swing.JTextField.class)) {
                field.select(0, 0);
                field.getCaret().setVisible(false);
            }
            JRootPane root = frame.getRootPane();
            BufferedImage image = new BufferedImage(root.getWidth() * 2, root.getHeight() * 2, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            g.scale(2, 2);
            root.paint(g);
            g.dispose();
            try {
                javax.imageio.ImageIO.write(image, "png", file.toFile());
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        System.out.println("  " + file.getFileName());
    }

    private static <T> java.util.List<T> find(Container root, Class<T> type) {
        java.util.List<T> found = new java.util.ArrayList<>();
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) found.add(type.cast(c));
            if (c instanceof Container inner) found.addAll(find(inner, type));
        }
        return found;
    }

    private static void onSwing(Runnable r) throws Exception {
        SwingUtilities.invokeAndWait(r);
    }
}
