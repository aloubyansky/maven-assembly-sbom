package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * A rendered-agnostic report.
 *
 * @param profile the profile name, or {@code null} for audit-only reports
 */
public record Report(String title, List<InputInfo> inputs, String profile, List<ViewResult> results) {
}
