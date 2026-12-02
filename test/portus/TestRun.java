package portus;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Objects;

/**
 * The test runner and its checks. A test class is a plain class: each method that takes nothing,
 * returns nothing and is neither static nor private is a test. Each test runs on a new instance,
 * in name order, after the class's {@code setUp()} and before its {@code tearDown()} when it has
 * them. {@code make test} starts one JVM per class, so a test may set system properties.
 *
 * <pre>java portus.ProtocolTest [part of a test's name]</pre>
 */
public final class TestRun {
    private TestRun() {
    }

    /** A check that did not hold. */
    public static final class Failure extends RuntimeException {
        public Failure(String message) {
            super(message);
        }
    }

    /** Thrown by a test that cannot run on this machine; the reason is printed. */
    public static final class Skipped extends RuntimeException {
        public Skipped(String reason) {
            super(reason);
        }
    }

    public static void check(boolean condition, String what) {
        if (!condition) throw new Failure(what);
    }

    public static void expect(Object actual, Object expected) {
        if (actual instanceof byte[] a && expected instanceof byte[] e) {
            if (!Arrays.equals(a, e)) {
                throw new Failure("expected bytes " + HexFormat.of().formatHex(e) + " but got " + HexFormat.of().formatHex(a));
            }
        } else if (!Objects.equals(actual, expected)) {
            throw new Failure("expected <" + expected + "> but got <" + actual + ">");
        }
    }

    /** Runs the tests of {@code type} whose names contain {@code args[0]}, or all of them, then exits. */
    public static void run(Class<?> type, String[] args) throws Exception {
        Constructor<?> create = type.getDeclaredConstructor();
        create.setAccessible(true);
        Method setUp = hook(type, "setUp"), tearDown = hook(type, "tearDown");
        Method[] methods = type.getDeclaredMethods();
        Arrays.sort(methods, Comparator.comparing(Method::getName));
        int passed = 0, failed = 0, skipped = 0;
        for (Method method : methods) {
            if (!isTest(method) || method.equals(setUp) || method.equals(tearDown)) continue;
            if (args.length > 0 && !method.getName().contains(args[0])) continue;
            method.setAccessible(true);
            Object test = create.newInstance();
            String outcome;
            try {
                if (setUp != null) setUp.invoke(test);
                method.invoke(test);
                outcome = "pass";
            } catch (InvocationTargetException e) {
                outcome = e.getCause() instanceof Skipped s ? "skip  (" + s.getMessage() + ")" : "FAIL  " + e.getCause();
            }
            if (tearDown != null) {
                try {
                    tearDown.invoke(test);
                } catch (InvocationTargetException e) {
                    // A test that can't be cleaned up after fails; the others still run.
                    if (!outcome.startsWith("FAIL")) outcome = "FAIL  tearDown: " + e.getCause();
                }
            }
            if (outcome.equals("pass")) passed++;
            else if (outcome.startsWith("skip")) skipped++;
            else failed++;
            System.out.printf("  %-64s %s%n", method.getName(), Printable.of(outcome));
        }
        System.out.printf("%n%d passed, %d failed, %d skipped%n", passed, failed, skipped);
        System.exit(failed == 0 ? 0 : 1);
    }

    private static boolean isTest(Method method) {
        int modifiers = method.getModifiers();
        return method.getParameterCount() == 0 && method.getReturnType() == void.class
                && !Modifier.isStatic(modifiers) && !Modifier.isPrivate(modifiers) && !method.isSynthetic();
    }

    private static Method hook(Class<?> type, String name) {
        try {
            Method method = type.getDeclaredMethod(name);
            method.setAccessible(true);
            return method;
        } catch (NoSuchMethodException e) {
            return null;
        }
    }
}
