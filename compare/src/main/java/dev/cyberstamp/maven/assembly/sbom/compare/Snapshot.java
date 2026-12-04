package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;
import java.util.Set;

/**
 * A flat view of an SBOM.
 *
 * @param source a display name of where the SBOM came from
 * @param subject the metadata component purl, else {@code name version}
 * @param subjectLabel the {@link Entry#label() label} of the metadata component, or {@code null}
 * @param tool {@code name version} of the first tool, or {@code null}
 * @param entries all components, nested ones included, flattened
 * @param edges dependency edges between entry labels
 */
public record Snapshot(String source, String subject, String subjectLabel, String tool, List<Entry> entries, Set<Edge> edges) {
}
