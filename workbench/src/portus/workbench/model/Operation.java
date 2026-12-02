package portus.workbench.model;

/**
 * What the user asked the workbench to do. The workbench's own name for an operation, not a
 * protocol value: the protocol has no single frame for these (a listing is several
 * frames, a share's files are listed with LIST, the shares themselves with LIST_SHARES).
 */
public enum Operation {
    LIST,
    DELETE,
    RENAME,
    DOWNLOAD,
    UPLOAD,
    MKDIR
}
