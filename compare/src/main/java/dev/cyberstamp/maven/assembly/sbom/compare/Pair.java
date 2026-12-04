package dev.cyberstamp.maven.assembly.sbom.compare;

/**
 * A before entry matched with an after entry.
 */
public record Pair(PairKind kind, Entry before, Entry after) {
}
