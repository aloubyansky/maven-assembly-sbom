package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * The outcome of a view: a one-line summary and the tables that have rows.
 */
public record ViewResult(String id, String title, String summary, List<Table> tables) {

    public ViewResult {
        tables = List.copyOf(tables);
    }

    /** A result whose summary is {@code no changes} when none of the tables has rows. */
    public static ViewResult of(String id, String title, String summary, List<Table> tables) {
        List<Table> nonEmpty = tables.stream().filter(t -> !t.rows().isEmpty()).toList();
        return new ViewResult(id, title, nonEmpty.isEmpty() ? "no changes" : summary, nonEmpty);
    }
}
