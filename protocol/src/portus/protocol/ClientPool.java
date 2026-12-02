package portus.protocol;

import java.io.IOException;
import java.util.ArrayDeque;

/**
 * A few connections to one server, opened as they are needed and reused, so that a listing
 * does not wait behind a transfer (specification 6.2: one request at a time per connection,
 * several connections per client). Each piece of work gets a connection to itself.
 *
 * <p>A connection goes back to the pool only if its last exchange ended in step with the
 * server: the work returned, or the server answered an error that leaves the connection open.
 * After anything else it is closed. A failure on this side in the middle of a download, a
 * full disk for instance, leaves frames unread, and the next request would read them as its
 * answer.
 */
public final class ClientPool implements AutoCloseable {
    /** Opens one more connection, with everything that involves: the server's key, this client's key. */
    public interface Connector {
        Client connect() throws IOException;
    }

    public interface Work<T> {
        T with(Client client) throws IOException;
    }

    private record Idle(Client client, long since) {
    }

    private final Connector connector;
    private final int max;
    private final ArrayDeque<Idle> idle = new ArrayDeque<>();
    private int open;
    private boolean closed;
    private long staleAfterNanos = 30_000_000_000L;

    public ClientPool(Connector connector, int max) {
        if (max < 1) throw new IllegalArgumentException("a pool needs at least one connection");
        this.connector = connector;
        this.max = max;
    }

    /** Runs {@code work} on a connection nothing else is using, waiting for one if all are busy. */
    public <T> T run(Work<T> work) throws IOException {
        Client client = borrow();
        boolean inStep = false;
        try {
            T result = work.with(client);
            inStep = true;
            return result;
        } catch (RequestFailedException refused) {
            inStep = !refused.fatal;
            throw refused;
        } finally {
            giveBack(client, inStep && !client.isClosed());
        }
    }

    private Client borrow() throws IOException {
        synchronized (this) {
            while (true) {
                if (closed) throw new IOException("the connection pool is closed");
                Idle candidate = idle.pollLast(); // the most recently used: the least likely to have timed out
                if (candidate != null) {
                    // The server closes a connection that stays silent for its idle timeout. One
                    // that has rested half that long is not trusted with a request.
                    if (candidate.client().isClosed() || System.nanoTime() - candidate.since() > staleAfterNanos) {
                        candidate.client().close();
                        open--;
                        continue;
                    }
                    return candidate.client();
                }
                if (open < max) {
                    open++;
                    break;
                }
                try {
                    wait();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted while waiting for a connection");
                }
            }
        }
        try {
            Client fresh = connector.connect();
            synchronized (this) {
                staleAfterNanos = Math.max(1, fresh.limits().idleTimeoutSeconds()) * 500_000_000L;
            }
            return fresh;
        } catch (IOException | RuntimeException e) {
            synchronized (this) {
                open--;
                notifyAll();
            }
            throw e;
        }
    }

    private synchronized void giveBack(Client client, boolean reusable) {
        if (reusable && !closed) {
            idle.addLast(new Idle(client, System.nanoTime()));
        } else {
            client.close();
            open--;
        }
        notifyAll();
    }

    /** Connections open right now, in use or not. */
    public synchronized int open() {
        return open;
    }

    /** Closes the idle connections; those in use are closed as their work ends. */
    @Override
    public synchronized void close() {
        closed = true;
        for (Idle each : idle) each.client().close();
        open -= idle.size();
        idle.clear();
        notifyAll();
    }
}
