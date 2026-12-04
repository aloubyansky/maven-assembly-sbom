package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * Renders a report as Markdown.
 */
public final class MarkdownRenderer {

    private MarkdownRenderer() {
    }

    public static String render(Report report) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(report.title()).append("\n\n");
        List<List<String>> inputRows = report.inputs().stream()
                .map(i -> List.of(nz(i.role()), nz(i.source()), nz(i.subject()), nz(i.tool()))).toList();
        table(sb, List.of("Role", "Source", "Subject", "Generator"), inputRows);
        sb.append('\n');
        if (report.profile() != null) {
            sb.append("Profile: ").append(report.profile()).append("\n\n");
        }
        for (ViewResult r : report.results()) {
            sb.append("## ").append(r.title()).append("\n\n").append(r.summary()).append("\n\n");
            for (Table t : r.tables()) {
                sb.append("### ").append(t.heading()).append("\n\n");
                table(sb, t.columns(), t.rows());
                sb.append('\n');
            }
        }
        return sb.toString();
    }

    private static String nz(String s) {
        return s == null ? View.MISSING : s;
    }

    private static void table(StringBuilder sb, List<String> columns, List<List<String>> rows) {
        row(sb, columns);
        sb.append('|');
        columns.forEach(c -> sb.append(" --- |"));
        sb.append('\n');
        rows.forEach(r -> row(sb, r));
    }

    private static void row(StringBuilder sb, List<String> cells) {
        sb.append('|');
        for (String c : cells) {
            sb.append(' ').append(escape(c)).append(" |");
        }
        sb.append('\n');
    }

    private static String escape(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\n", " ");
    }
}
