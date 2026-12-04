package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * A titled table of text cells.
 */
public record Table(String heading, List<String> columns, List<List<String>> rows) {

    public Table {
        columns = List.copyOf(columns);
        rows = rows.stream().map(List::copyOf).toList();
    }
}
