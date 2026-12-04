package dev.cyberstamp.maven.assembly.sbom.compare;

/**
 * How a before entry was matched with an after entry.
 */
public enum PairKind {
    /** Same package, version and nesting path. */
    EXACT,
    /** Same package and version at a different nesting path. */
    MOVED,
    /** Same package at a different version. */
    VERSION_CHANGED,
    /** A package that became a file, a file that became a package, or a different package, at the same location. */
    REIDENTIFIED,
    /** Two files at the same location (or of the same name and nesting). */
    FILE
}
