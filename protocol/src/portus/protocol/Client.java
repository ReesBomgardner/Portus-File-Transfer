package portus.protocol;

import portus.protocol.Messages.*;

import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

/**
 * One Portus connection, from the client's side: the handshake, then one request at a time.
 * Not thread-safe; to do two things at once, open two.
 *
 * <p>It runs over any pair of streams and knows nothing of TLS; {@code TlsClient} opens the
 * connection it runs on.
 */
public final class Client implements AutoCloseable {
    private final InputStream in;
    private final OutputStream out;
    private final Closeable transport;
    private final HelloOk limits;
    private final FrameTap tap;
    private boolean closed;

    /** Performs the handshake on an established transport. */
    public Client(InputStream in, OutputStream out, Closeable transport) throws IOException {
        this(in, out, transport, FrameTap.NONE);
    }

    /** As above, with every frame of the connection, the handshake's included, shown to {@code tap}. */
    public Client(InputStream in, OutputStream out, Closeable transport, FrameTap tap) throws IOException {
        this.in = in;
        this.out = out;
        this.transport = transport;
        this.tap = tap == null ? FrameTap.NONE : tap;
        send(FrameType.HELLO, new Hello(Messages.VERSION, Messages.VERSION).encode());
        HelloOk ok = HelloOk.parse(expect(FrameType.HELLO_OK));
        if (ok.version() != Messages.VERSION) {
            throw fail("the server chose version " + ok.version() + ", which was not offered");
        }
        this.limits = ok;
    }

    /** What the server announced: name and file size limits, and its idle timeout. */
    public HelloOk limits() {
        return limits;
    }

    public void ping() throws IOException {
        send(FrameType.PING, new byte[0]);
        Messages.requireEmpty(FrameType.PONG, expect(FrameType.PONG));
    }

    public List<ShareEntry> listShares() throws IOException {
        send(FrameType.LIST_SHARES, new byte[0]);
        return Shares.parse(expect(FrameType.SHARES)).shares();
    }

    /** One page: the files after {@code after} ("" for the start), at most {@code limit} (0: as many as fit). */
    public ListPage list(String share, String after, int limit) throws IOException {
        return list(share, "", after, limit);
    }

    /** A page of {@code folder}, a path in the share, or "" for the share's own folder. */
    public ListPage list(String share, String folder, String after, int limit) throws IOException {
        send(FrameType.LIST, new ListRequest(share, folder, after, limit).encode());
        return ListPage.parse(expect(FrameType.LIST_PAGE));
    }

    /** Everything in the share's own folder: files and folders. */
    public List<FileEntry> listAll(String share) throws IOException {
        return listAll(share, "");
    }

    /** Everything in {@code folder}, by repeating {@link #list} until the server reports no more. */
    public List<FileEntry> listAll(String share, String folder) throws IOException {
        List<FileEntry> all = new ArrayList<>();
        String after = "";
        while (true) {
            ListPage page = list(share, folder, after, 0);
            all.addAll(page.files());
            if (!page.more()) return all;
            if (page.files().isEmpty()) throw fail("the server sent an empty page but says there is more");
            after = page.files().get(page.files().size() - 1).name();
        }
    }

    public void delete(String share, String name) throws IOException {
        delete(share, name, false);
    }

    /** Deletes a file or a folder; a folder with something in it only with {@code recursive}. */
    public void delete(String share, String path, boolean recursive) throws IOException {
        send(FrameType.DELETE, new Delete(share, path, recursive ? Messages.FLAG_RECURSIVE : 0).encode());
        Messages.requireEmpty(FrameType.OK, expect(FrameType.OK));
    }

    /** Makes one folder, whose parent must exist. */
    public void mkdir(String share, String path) throws IOException {
        send(FrameType.MKDIR, new Messages.Mkdir(share, path).encode());
        Messages.requireEmpty(FrameType.OK, expect(FrameType.OK));
    }

    public void rename(String share, String from, String to, boolean overwrite) throws IOException {
        send(FrameType.RENAME, new Rename(share, from, to, overwrite ? Messages.FLAG_OVERWRITE : 0).encode());
        Messages.requireEmpty(FrameType.OK, expect(FrameType.OK));
    }

    /**
     * Uploads {@code source} as {@code name}. With {@code resume}, continues an upload of the same
     * name and size that an earlier connection left unfinished. Returns the offset the server
     * resumed from (0 for a fresh upload).
     */
    public long upload(String share, String name, Path source, boolean overwrite, boolean resume) throws IOException {
        return upload(share, name, source, overwrite, resume, Progress.NONE);
    }

    public long upload(String share, String name, Path source, boolean overwrite, boolean resume, Progress progress) throws IOException {
        try (FileChannel file = FileChannel.open(source, StandardOpenOption.READ)) {
            long size = file.size();
            int flags = (overwrite ? Messages.FLAG_OVERWRITE : 0) | (resume ? Messages.FLAG_RESUME : 0);
            send(FrameType.UPLOAD, new Upload(share, name, size, flags).encode());
            long offset = UploadOk.parse(expect(FrameType.UPLOAD_OK)).offset();
            if (offset > size || (!resume && offset != 0)) throw fail("the server answered an impossible offset: " + offset);

            // The digest covers the whole file, so the part the server already has is read too.
            MessageDigest digest = sha256();
            ByteBuffer buffer = ByteBuffer.allocate(Frames.MAX_PAYLOAD);
            long position = 0;
            while (position < size) {
                buffer.clear();
                buffer.limit((int) Math.min(buffer.capacity(), size - position));
                int n = file.read(buffer, position);
                if (n <= 0) throw fail(source + " got shorter while it was being uploaded");
                digest.update(buffer.array(), 0, n);
                if (position >= offset) {
                    send(FrameType.DATA, java.util.Arrays.copyOf(buffer.array(), n));
                } else if (position + n > offset) {
                    int skip = (int) (offset - position);
                    send(FrameType.DATA, java.util.Arrays.copyOfRange(buffer.array(), skip, n));
                }
                position += n;
                if (position > offset) progress.moved(position, size);
            }
            send(FrameType.END, new End(digest.digest()).encode());
            Messages.requireEmpty(FrameType.OK, expect(FrameType.OK));
            return offset;
        }
    }

    /** What a download did: the file's size and time, and how many bytes were already held. */
    public record Downloaded(long size, long modifiedMillis, long resumedFrom) {
    }

    /**
     * Downloads {@code name} to {@code target}. The content is kept beside the target under a
     * hidden name until its SHA-256 matches the server's, and only then takes the target's name.
     * With {@code resume}, a partial copy left by an earlier attempt is continued if the server's
     * file still has the size and time recorded then.
     */
    public Downloaded download(String share, String name, Path target, boolean resume) throws IOException {
        return download(share, name, target, resume, Progress.NONE);
    }

    public Downloaded download(String share, String name, Path target, boolean resume, Progress progress) throws IOException {
        Path partial = target.resolveSibling("." + target.getFileName() + ".portus-part");
        Path record = target.resolveSibling("." + target.getFileName() + ".portus-part.meta");
        long offset = 0;
        String expected = null;
        if (resume && Files.isRegularFile(partial) && Files.isRegularFile(record)) {
            offset = Files.size(partial);
            expected = Files.readString(record, StandardCharsets.UTF_8).strip();
        } else {
            Files.deleteIfExists(partial);
            Files.deleteIfExists(record);
        }

        // The local file is opened before anything is sent: a folder that is missing or
        // can't be written fails here, with the connection still in step and nothing to drain.
        FileChannel file = FileChannel.open(partial, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
        boolean keepPartial = offset > 0;
        try {
            DownloadOk ok;
            try {
                send(FrameType.DOWNLOAD, new Download(share, name, offset).encode());
                ok = DownloadOk.parse(expect(FrameType.DOWNLOAD_OK));
            } catch (RequestFailedException e) {
                if (offset == 0 || e.error != ErrorCode.INVALID_OFFSET || e.fatal) throw e;
                ok = null; // the file is now shorter than the partial copy
            }
            String actual = ok == null ? null : ok.size() + " " + ok.modifiedMillis();
            if (offset > 0 && !sameVersion(actual, expected)) {
                // The server's file changed since the partial copy was made. There is no cancel, so
                // what the server is sending is read and dropped, then the download starts over.
                if (ok != null) receive(ok.size() - offset, null, null, Progress.NONE, 0, 0);
                file.close();
                keepPartial = false;
                Files.deleteIfExists(partial);
                Files.deleteIfExists(record);
                return download(share, name, target, false, progress);
            }

            Files.writeString(record, actual, StandardCharsets.UTF_8);
            keepPartial = true; // from here an interrupted transfer is kept for resume
            MessageDigest digest = sha256();
            ByteBuffer buffer = ByteBuffer.allocate(Frames.MAX_PAYLOAD);
            for (long position = 0; position < offset; ) {
                buffer.clear();
                buffer.limit((int) Math.min(buffer.capacity(), offset - position));
                int n = file.read(buffer, position);
                if (n <= 0) throw new IOException(partial + " changed during the download");
                digest.update(buffer.array(), 0, n);
                position += n;
            }
            file.position(offset);
            byte[] theirs = receive(ok.size() - offset, file, digest, progress, offset, ok.size());
            if (!MessageDigest.isEqual(theirs, digest.digest())) {
                file.close();
                keepPartial = false;
                Files.deleteIfExists(partial);
                Files.deleteIfExists(record);
                throw new IOException("the SHA-256 of " + name + " does not match the server's; nothing was kept");
            }
            file.force(true);
            file.close();
            Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            Files.deleteIfExists(record);
            return new Downloaded(ok.size(), ok.modifiedMillis(), offset);
        } finally {
            if (file.isOpen()) file.close();
            if (!keepPartial) {
                // Refused before any byte arrived: the empty file made to check the folder goes.
                try {
                    if (Files.isRegularFile(partial) && Files.size(partial) == 0 && !Files.exists(record)) Files.delete(partial);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static boolean sameVersion(String actual, String expected) {
        return actual != null && actual.equals(expected);
    }

    /** Reads exactly {@code remaining} bytes of DATA, then END; returns the server's digest. */
    private byte[] receive(long remaining, FileChannel into, MessageDigest digest, Progress progress, long done, long total) throws IOException {
        while (true) {
            Frames.Header header = nextHeader();
            if (header.type() == FrameType.DATA) {
                Messages.requireDataLength(header.length());
                if (header.length() > remaining) throw fail("the server sent more bytes than it announced");
                byte[] data = payload(header);
                if (into != null) {
                    ByteBuffer buffer = ByteBuffer.wrap(data);
                    while (buffer.hasRemaining()) into.write(buffer);
                }
                if (digest != null) digest.update(data);
                remaining -= data.length;
                done += data.length;
                progress.moved(done, total);
            } else if (header.type() == FrameType.END) {
                if (remaining > 0) throw fail("the server ended the file " + remaining + " bytes early");
                return End.parse(payload(header)).sha256();
            } else if (header.type() == FrameType.ERROR) {
                throw error(payload(header));
            } else {
                throw fail("unexpected " + header.type() + " during a download");
            }
        }
    }

    // ------------------------------------------------------------------ frames

    private void send(FrameType type, byte[] payload) throws IOException {
        if (closed) throw new IOException("the connection is closed");
        Frames.write(out, type, payload);
        show(FrameTap.Direction.SENT, type, payload);
    }

    /** Reads the payload that follows {@code header}; the frame has then arrived whole. */
    private byte[] payload(Frames.Header header) throws IOException {
        byte[] payload = Frames.readPayload(in, header);
        show(FrameTap.Direction.RECEIVED, header.type(), payload);
        return payload;
    }

    private void show(FrameTap.Direction direction, FrameType type, byte[] payload) {
        if (tap == FrameTap.NONE) return;
        try {
            tap.frame(direction, type, payload.length, type == FrameType.DATA ? null : payload.clone());
        } catch (RuntimeException ignored) {
            // an inspector's fault is not the connection's
        }
    }

    /** The payload of the next frame, which must be {@code type}; an ERROR frame is thrown. */
    private byte[] expect(FrameType type) throws IOException {
        Frames.Header header = nextHeader();
        byte[] payload = payload(header);
        if (header.type() == FrameType.ERROR) throw error(payload);
        if (header.type() != type) throw fail("expected " + type + " but the server sent " + header.type());
        return payload;
    }

    private Frames.Header nextHeader() throws IOException {
        Frames.Header header;
        try {
            header = Frames.readHeader(in);
        } catch (ProtocolException e) {
            throw fail("the server sent a bad frame: " + e.getMessage());
        }
        if (header == null) {
            close();
            throw new EOFException("the server closed the connection");
        }
        if (!header.type().sentByServer()) throw fail("the server sent " + header.type() + ", which only a client sends");
        return header;
    }

    private RequestFailedException error(byte[] payload) throws IOException {
        ErrorMessage message = ErrorMessage.parse(payload);
        if (message.fatal()) close();
        return new RequestFailedException(message.code(), message.fatal());
    }

    /** A protocol failure by the server: the connection can't be trusted any further. */
    private IOException fail(String what) {
        close();
        return new IOException(what);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has SHA-256
        }
    }

    public boolean isClosed() {
        return closed;
    }

    @Override
    public void close() {
        closed = true;
        try {
            transport.close();
        } catch (IOException ignored) {
        }
    }
}
