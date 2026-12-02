package portus.protocol;

/** Told how far a transfer has got, after each piece: bytes done (resumed part included) of the total. */
@FunctionalInterface
public interface Progress {
    Progress NONE = (done, total) -> { };

    void moved(long done, long total);
}
