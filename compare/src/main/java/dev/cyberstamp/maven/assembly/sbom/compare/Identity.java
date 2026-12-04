package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * Identity evidence of a component: the identified field, its confidence and the techniques used.
 */
public record Identity(String field, double confidence, List<String> techniques) {
}
