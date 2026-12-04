package dev.cyberstamp.maven.assembly.sbom.compare;

/**
 * A dependency edge between two entries, expressed with entry labels (never bom-refs).
 */
public record Edge(String from, String to) {
}
