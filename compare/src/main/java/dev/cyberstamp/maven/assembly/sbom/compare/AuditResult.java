package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * Findings of auditing a distribution against an SBOM.
 *
 * @param hashMismatches rows of location, algorithm, recorded hash, actual hash
 * @param notCheckable the number of components without a location
 */
public record AuditResult(String distribution, int checkedComponents, List<String> missingLocations,
        List<List<String>> hashMismatches, List<String> unrecordedFiles, int notCheckable) {

    public ViewResult toViewResult(String role) {
        String summary = missingLocations.size() + " missing, " + hashMismatches.size() + " hash mismatches, "
                + unrecordedFiles.size() + " unrecorded, " + notCheckable + " not checkable";
        List<Table> tables = List.of(
                new Table("Missing locations", List.of("Location"), missingLocations.stream().map(List::of).toList()),
                new Table("Hash mismatches", List.of("Location", "Algorithm", "Recorded", "Actual"), hashMismatches),
                new Table("Unrecorded files", List.of("File"), unrecordedFiles.stream().map(List::of).toList()));
        return new ViewResult("audit", "Audit (" + role + ")", summary,
                tables.stream().filter(t -> !t.rows().isEmpty()).toList());
    }
}
