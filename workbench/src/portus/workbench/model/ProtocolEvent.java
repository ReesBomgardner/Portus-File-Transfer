package portus.workbench.model;

import portus.protocol.ErrorCode;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * What the client engine reports to the UI, delivered on the Swing thread.
 */
public sealed interface ProtocolEvent {

    record FileEntry(
            String name,
            long sizeBytes,
            long lastModifiedEpochMs,
            String formatBadge,
            String statusBadge,
            boolean isHighlighted,
            boolean isServerSide,
            boolean isFolder
    ) {
        public FileEntry(String name, long sizeBytes, long lastModifiedEpochMs, String formatBadge, String statusBadge,
                         boolean isHighlighted, boolean isServerSide) {
            this(name, sizeBytes, lastModifiedEpochMs, formatBadge, statusBadge, isHighlighted, isServerSide, false);
        }
    }

    record TransferTelemetry(
            Operation command,
            String filename,
            String targetDetail,
            long bytesTransferred,
            long totalBytes,
            int chunksCompleted,
            int totalChunks,
            int chunkSizeBytes,
            double throughputMbps,
            String channelStateLabel,
            boolean isActive,
            boolean isError
    ) {
        public double progressRatio() {
            if (totalBytes <= 0) return 0.0;
            return Math.min(1.0, Math.max(0.0, (double) bytesTransferred / (double) totalBytes));
        }

        public int progressPercent() {
            return (int) Math.round(progressRatio() * 100.0);
        }
    }

    record Connected(
            String remoteHost,
            int remotePort,
            String localEndpoint,
            Operation command,
            Instant timestamp
    ) implements ProtocolEvent {}

    record FrameSent(
            DissectedFrame frame
    ) implements ProtocolEvent {}

    record FrameReceived(
            DissectedFrame frame
    ) implements ProtocolEvent {}

    /** Progress during an upload or download, sent about 30 times per transfer. */
    record ChunkProgress(
            TransferTelemetry telemetry
    ) implements ProtocolEvent {}


    /**
     * Something failed on the client's side, so no error code came from the server: the server
     * was unreachable, the connection dropped, or another operation was still running.
     */
    record LocalError(
            Operation command,
            String targetFilename,
            String diagnosticMessage
    ) implements ProtocolEvent {}

    /**
     * @param chosenFolder  the local folder chosen when this was read; null when none was
     * @param clientFolder  the local folder the client files are from: the chosen one, or null
     *                      when none was chosen or the chosen one is gone
     * @param serverIsLocal whether the server runs on this machine
     */
    record DirectorySynced(
            Path chosenFolder,
            Path clientFolder,
            List<FileEntry> clientFiles,
            List<FileEntry> serverFiles,
            boolean serverIsLocal,
            String serverFolder
    ) implements ProtocolEvent {}

    /** A transfer asked for, as the queue shows it. */
    record QueuedTransfer(long id, Operation command, String filename, boolean running) {
    }

    /** The transfers asked for and not yet finished, the one running first. */
    record TransfersQueued(List<QueuedTransfer> transfers) implements ProtocolEvent {}

    /** A transfer stopped by the user; {@code note} says what asking for it again does. */
    record TransferCancelled(Operation command, String filename, String note) implements ProtocolEvent {}

    /**
     * What a folder on the server holds, counted before it is deleted with everything in it, so
     * that the question asked first can say how much goes.
     *
     * @param paths the folders counted together, inside the selected share
     */
    record FolderCounted(
            List<String> paths,
            long files,
            long folders,
            long bytes
    ) implements ProtocolEvent {
        /** The first folder counted: the only one when one was asked about. */
        public String path() {
            return paths.get(0);
        }
    }

    /**
     * The local folder alone, read again: after choosing it, opening a subfolder, or returning to
     * the window. {@code chosenFolder} and {@code folder} as in {@link DirectorySynced}.
     */
    record LocalListed(
            Path chosenFolder,
            Path folder,
            List<FileEntry> entries
    ) implements ProtocolEvent {}

    /** A share as the server offers it to this key. A capacity of 0 means none is set. */
    record ShareInfo(
            String name,
            boolean writable,
            long capacityBytes,
            long usedBytes
    ) {}

    /** The shares this key may use, and the one whose files are being shown (null if there is none). */
    record SharesListed(
            List<ShareInfo> shares,
            String selected
    ) implements ProtocolEvent {}

    /**
     * The server answered a request with an error.
     *
     * @param error            the error, or null for a code this client does not know
     * @param connectionClosed whether the server closed the connection with it
     * @param explanation      the same in words, for the user
     */
    record Refused(
            Operation command,
            String targetFilename,
            ErrorCode error,
            boolean connectionClosed,
            String explanation
    ) implements ProtocolEvent {}

    /**
     * An operation stopped because finishing it would replace a file, and it was not told to.
     * Nothing was changed. To go on, the same operation is asked for again with replacing allowed.
     *
     * @param filename   the file that would be replaced: on the server for an upload or a
     *                   rename, in the local folder for a download
     * @param renameFrom for a rename, the file being renamed; otherwise null
     * @param source     for an upload, the local file to send if the user agrees; otherwise null
     */
    /**
     * A transfer or rename that would replace something, waiting for the user's answer. For an
     * upload {@code source} is the local file; for a download, the local folder it goes into
     * (null for the open one).
     */
    record ReplaceNeeded(
            Operation command,
            String filename,
            String renameFrom,
            Path source
    ) implements ProtocolEvent {
        public ReplaceNeeded(Operation command, String filename, String renameFrom) {
            this(command, filename, renameFrom, null);
        }
    }

    /**
     * @param filename the file as it now exists (a download that couldn't be checked may be saved
     *                 under a new name)
     * @param note     something the user should know about the result, or null
     */
    record TransferCompleted(
            Operation command,
            String filename,
            long totalBytes,
            long durationMs,
            String note
    ) implements ProtocolEvent {
        public TransferCompleted(Operation command, String filename, long totalBytes, long durationMs) {
            this(command, filename, totalBytes, durationMs, null);
        }
    }
}
