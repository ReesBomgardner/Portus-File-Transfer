package portus.protocol;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

/**
 * What counts as a folder on disk, decided in one place. A folder is a directory itself: not
 * a symbolic link to one, and not a Windows junction or any other reparse point. The JDK
 * reports a junction as a directory that is also "other" ({@code isDirectory() && isOther()}),
 * not as a link, so {@code isDirectory(path, NOFOLLOW_LINKS)} is true for one, and entering it
 * leaves the folder it is in: a client could read and write outside its share through a
 * junction made with {@code mklink /J}. Any reparse point is
 * refused, not only junctions: Java can't read the reparse tag, and refusing is the safe side.
 * A folder that OneDrive keeps as a placeholder is a reparse point too, and so isn't a folder
 * here.
 */
public final class Folders {
    private Folders() {
    }

    /** True if {@code attributes}, read without following links, are those of a folder itself. */
    public static boolean isPlain(BasicFileAttributes attributes) {
        return attributes.isDirectory() && !attributes.isOther() && !attributes.isSymbolicLink();
    }

    /** True if {@code path} is a folder itself (links, junctions and other reparse points are not). */
    public static boolean isPlain(Path path) {
        try {
            return isPlain(Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS));
        } catch (IOException e) {
            return false;
        }
    }
}
