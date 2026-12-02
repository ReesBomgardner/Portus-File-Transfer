package portus;

import portus.protocol.Folders;
import portus.protocol.tls.Identity;
import portus.protocol.Names;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * Windows' rules, checked on any system: the names Windows can't hold as one ordinary file
 * (specification 5.1, rule 8) and the access list a private file may have (ADR-0002,
 * decision 10). The server and clients that apply them are checked in {@code ProtocolTest}
 * and {@code WorkbenchEngineTest}; that Windows itself agrees is checked by the Windows run
 * ({@code tools/windows/test.ps1}).
 */
public final class WindowsRulesTest {

    void namesWindowsCanNotHoldAreRefusedWithAReason() {
        for (String name : List.of("a:b", "report.pdf:hidden", "a<b", "a>b", "a\"b", "a|b", "a?b", "a*b")) {
            check(Names.whyNotOnWindows(name) != null && Names.whyNotOnWindows(name).contains("can't contain"), name + " was accepted");
        }
        for (String name : List.of("a.", "a ", "notes.txt.", "photo.jpg ")) {
            check(Names.whyNotOnWindows(name) != null && Names.whyNotOnWindows(name).contains("end with"), name + " was accepted");
        }
        for (String name : List.of("CON", "con", "Nul", "NUL.txt", "nul.tar.gz", "AUX", "PRN.log", "COM1", "com9.txt", "LPT1",
                "LPT¹", "COM³.bin", "NUL .txt")) {
            check(Names.whyNotOnWindows(name) != null && Names.whyNotOnWindows(name).contains("device name"), name + " was accepted");
        }
        // Names that only look like those are ordinary files.
        for (String name : List.of("console.txt", "CONTRACT.pdf", "null.txt", "COM10", "LPT", "aux-notes.md", "a.b.c", "Résumé.pdf",
                "IMAX trailer (2024).mkv", ".hidden-is-rule-7-not-8")) {
            expect(Names.whyNotOnWindows(name), null);
        }
    }

    void theRuleAppliesOnlyWhereWindowsRulesDo() {
        String before = System.getProperty("portus.windowsNames");
        try {
            System.setProperty("portus.windowsNames", "false");
            boolean onWindows = System.getProperty("os.name", "").startsWith("Windows");
            expect(Names.windowsRules(), onWindows);
            if (!onWindows) expect(Names.whyInvalidHere("a:b", 255), null); // a Linux or macOS server may hold it
            System.setProperty("portus.windowsNames", "true");
            check(Names.whyInvalidHere("a:b", 255) != null, "a:b was accepted under Windows' rules");
            // The protocol's own rules still come first, with their own reasons.
            check(Names.whyInvalidHere("a/b", 255).contains("separator"), "the separator rule did not come first");
        } finally {
            if (before == null) System.clearProperty("portus.windowsNames");
            else System.setProperty("portus.windowsNames", before);
        }
    }

    // ------------------------------------------------------------------ private files on Windows

    private record Who(String name) implements UserPrincipal {
        @Override
        public String getName() {
            return name;
        }
    }

    private static final Who OWNER = new Who("DESKTOP-1\\rees");

    private static AclEntry allow(UserPrincipal who, Set<AclEntryPermission> permissions, AclEntryFlag... flags) {
        return AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(who).setPermissions(permissions)
                .setFlags(flags.length == 0 ? EnumSet.noneOf(AclEntryFlag.class) : EnumSet.copyOf(Arrays.asList(flags))).build();
    }

    void aPrivateFilesAccessListMayNameOnlyItsOwnerSystemAndAdministrators() {
        Set<AclEntryPermission> all = EnumSet.allOf(AclEntryPermission.class);
        Set<AclEntryPermission> read = EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.READ_ATTRIBUTES);
        // What a file in the user's own profile gets by default.
        List<AclEntry> profile = List.of(allow(OWNER, all), allow(new Who("NT AUTHORITY\\SYSTEM"), all),
                allow(new Who("BUILTIN\\Administrators"), all));
        expect(Identity.othersWithAccess(OWNER, profile), null);

        // What a file directly under C:\ gets: every signed-in user can read it.
        List<AclEntry> drive = new ArrayList<>(profile);
        drive.add(allow(new Who("NT AUTHORITY\\Authenticated Users"), read));
        drive.add(allow(new Who("BUILTIN\\Users"), read));
        expect(Identity.othersWithAccess(OWNER, drive), "NT AUTHORITY\\Authenticated Users, BUILTIN\\Users");

        // Seeing the file's attributes is not reading it; a deny is not access; an entry that only
        // passes to children doesn't apply to the file.
        List<AclEntry> harmless = new ArrayList<>(profile);
        harmless.add(allow(new Who("Everyone"), EnumSet.of(AclEntryPermission.READ_ATTRIBUTES, AclEntryPermission.SYNCHRONIZE)));
        harmless.add(AclEntry.newBuilder().setType(AclEntryType.DENY).setPrincipal(new Who("Guests")).setPermissions(all).build());
        harmless.add(allow(new Who("BUILTIN\\Users"), read, AclEntryFlag.INHERIT_ONLY, AclEntryFlag.FILE_INHERIT));
        expect(Identity.othersWithAccess(OWNER, harmless), null);

        // Write access alone is enough to refuse: the key could be replaced.
        expect(Identity.othersWithAccess(OWNER, List.of(allow(OWNER, all), allow(new Who("DESKTOP-1\\guest"),
                EnumSet.of(AclEntryPermission.WRITE_DATA)))), "DESKTOP-1\\guest");
    }

    /**
     * A file made from an Administrator window is owned by Administrators, though its maker can
     * still read it. It is private as long as nobody else can, and the account running the
     * program is the one the fix keeps.
     */
    void aFileMadeFromAnAdministratorWindowIsPrivateToItsMaker() {
        Set<AclEntryPermission> all = EnumSet.allOf(AclEntryPermission.class);
        Who administrators = new Who("BUILTIN\\Administrators");
        List<AclEntry> profile = List.of(allow(OWNER, all), allow(new Who("NT AUTHORITY\\SYSTEM"), all), allow(administrators, all));
        expect(Identity.othersWithAccess(administrators, OWNER, profile), null);
        expect(Identity.othersWithAccess(administrators, null, profile), "DESKTOP-1\\rees");
        List<AclEntry> shared = new ArrayList<>(profile);
        shared.add(allow(new Who("DESKTOP-1\\guest"), EnumSet.of(AclEntryPermission.READ_DATA)));
        expect(Identity.othersWithAccess(administrators, OWNER, shared), "DESKTOP-1\\guest");
    }

    /** What the JDK reports, with NOFOLLOW_LINKS, for each kind of entry (as measured on Windows 11). */
    void aJunctionOrAnyOtherReparsePointIsNotAFolder() {
        check(Folders.isPlain(attributes(true, false, false)), "a plain folder was refused");
        check(!Folders.isPlain(attributes(true, true, false)), "a junction (a folder that is also 'other') was taken for a folder");
        check(!Folders.isPlain(attributes(false, false, true)), "a symbolic link was taken for a folder");
        check(!Folders.isPlain(attributes(false, false, false)), "a file was taken for a folder");
    }

    private static BasicFileAttributes attributes(boolean directory, boolean other, boolean link) {
        return new BasicFileAttributes() {
            public FileTime lastModifiedTime() { return FileTime.fromMillis(0); }
            public FileTime lastAccessTime() { return FileTime.fromMillis(0); }
            public FileTime creationTime() { return FileTime.fromMillis(0); }
            public boolean isRegularFile() { return !directory && !other && !link; }
            public boolean isDirectory() { return directory; }
            public boolean isSymbolicLink() { return link; }
            public boolean isOther() { return other; }
            public long size() { return 0; }
            public Object fileKey() { return null; }
        };
    }

    void makePrivateLeavesOnlyTheOwner() throws Exception {
        Path dir = Files.createTempDirectory("portus-private");
        try {
            Path file = Files.writeString(dir.resolve("passphrase"), "x");
            Identity.makePrivate(file);
            Identity.requirePrivate(file, "passphrase file"); // throws if anyone else could read it
        } finally {
            try (var paths = Files.walk(dir)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    // ------------------------------------------------------------------ running

    public static void main(String[] args) throws Exception {
        TestRun.run(WindowsRulesTest.class, args);
    }
}
