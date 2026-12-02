package portus.server;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Bounds what a peer can cost the server before it has proved who it is (ADR-0002, decision 8). Every TLS handshake makes the server do public-key work for a stranger, so:
 *
 * <ul>
 * <li>a source may have only so many connections that have not yet finished the handshake and
 *     sent HELLO, and so may the server as a whole;</li>
 * <li>a source whose handshakes keep failing is banned for a while, and for twice as long each
 *     time it happens again.</li>
 * </ul>
 *
 * A source is an IPv4 address or an IPv6 /64 (one subscriber usually holds a whole /64). State
 * is in memory and starts empty after a restart.
 */
public final class Throttle {
    public static final int FAILURES_BEFORE_BAN = 5;
    public static final long FAILURE_WINDOW_MS = 60_000;
    public static final long FIRST_BAN_MS = 60_000;
    public static final long LONGEST_BAN_MS = 60 * 60_000;
    public static final long FORGET_AFTER_MS = 24 * 60 * 60_000L;

    public enum Admission { ADMITTED, BANNED, TOO_MANY_PENDING }

    private static final class Source {
        final ArrayDeque<Long> failures = new ArrayDeque<>();
        long bannedUntil;
        long nextBanMs = FIRST_BAN_MS;
        long lastFailure;
        int pending;
        boolean banLogged;
    }

    private final LongSupplier clock;
    private final int maxPendingPerSource;
    private final int maxPending;
    private final Map<String, Source> sources = new HashMap<>();
    private int pending;

    public Throttle(LongSupplier clockMillis, int maxPendingPerSource, int maxPending) {
        this.clock = clockMillis;
        this.maxPendingPerSource = maxPendingPerSource;
        this.maxPending = maxPending;
    }

    public static String sourceOf(InetAddress address) {
        byte[] raw = address.getAddress();
        if (address instanceof Inet6Address && raw.length == 16) {
            StringBuilder prefix = new StringBuilder();
            for (int i = 0; i < 8; i += 2) {
                prefix.append(String.format("%x:", ((raw[i] & 0xFF) << 8) | (raw[i + 1] & 0xFF)));
            }
            return prefix + ":/64";
        }
        return address.getHostAddress();
    }

    /** Decides whether a new connection may start a handshake; if admitted it counts as pending. */
    public synchronized Admission admit(String source) {
        long now = clock.getAsLong();
        Source s = sources.computeIfAbsent(source, k -> new Source());
        if (now < s.bannedUntil) return Admission.BANNED;
        if (s.pending >= maxPendingPerSource || pending >= maxPending) return Admission.TOO_MANY_PENDING;
        s.pending++;
        pending++;
        return Admission.ADMITTED;
    }

    /** The connection is no longer pending: it sent HELLO, or it ended. Call once per admission. */
    public synchronized void release(String source) {
        Source s = sources.get(source);
        if (s == null || s.pending == 0) return;
        s.pending--;
        pending--;
    }

    /** Records a failed handshake. Returns the length of the ban it caused, or 0. */
    public synchronized long failed(String source) {
        long now = clock.getAsLong();
        forgetOldSources(now);
        Source s = sources.computeIfAbsent(source, k -> new Source());
        if (s.lastFailure != 0 && now - s.lastFailure > FORGET_AFTER_MS) {
            s.nextBanMs = FIRST_BAN_MS;
            s.failures.clear();
        }
        s.lastFailure = now;
        s.failures.addLast(now);
        while (!s.failures.isEmpty() && now - s.failures.peekFirst() > FAILURE_WINDOW_MS) s.failures.removeFirst();
        if (s.failures.size() < FAILURES_BEFORE_BAN) return 0;
        long ban = s.nextBanMs;
        s.bannedUntil = now + ban;
        s.nextBanMs = Math.min(ban * 2, LONGEST_BAN_MS);
        s.failures.clear();
        s.banLogged = false;
        return ban;
    }

    /** True the first time it is asked during a ban, so a ban is logged once and not per attempt. */
    public synchronized boolean shouldLogBan(String source) {
        Source s = sources.get(source);
        if (s == null || s.banLogged) return false;
        s.banLogged = true;
        return true;
    }

    public synchronized int pending() {
        return pending;
    }

    private void forgetOldSources(long now) {
        sources.values().removeIf(s -> s.pending == 0 && now >= s.bannedUntil
                && s.lastFailure != 0 && now - s.lastFailure > FORGET_AFTER_MS);
    }
}
