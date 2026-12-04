package dev.cyberstamp.maven.assembly.sbom.compare;

/**
 * Describes an input of a report.
 */
public record InputInfo(String role, String source, String subject, String tool) {

    public static InputInfo of(String role, Snapshot s) {
        return new InputInfo(role, s.source(), s.subject(), s.tool());
    }
}
