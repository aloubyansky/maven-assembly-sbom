package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class MarkdownRendererTest {

    private static Report report(String cell) {
        Table t = new Table("Version changes", List.of("Kind", "Component", "Before", "After"),
                List.of(List.of("library", cell, "1", "2")));
        return new Report("SBOM comparison", List.of(new InputInfo("before", "a.json", "pkg:x", null)), "default",
                List.of(new ViewResult("inventory", "Inventory", "1 version changes", List.of(t))));
    }

    @Test
    void rendersHeadingsAndRows() {
        String md = MarkdownRenderer.render(report("g:a"));
        assertTrue(md.contains("# SBOM comparison"), md);
        assertTrue(md.contains("| Role | Source | Subject | Generator |"), md);
        assertTrue(md.contains("Profile: default"), md);
        assertTrue(md.contains("## Inventory"), md);
        assertTrue(md.contains("### Version changes"), md);
        assertTrue(md.contains("| library | g:a | 1 | 2 |"), md);
    }

    @Test
    void escapesPipes() {
        assertTrue(MarkdownRenderer.render(report("a|b")).contains("| library | a\\|b | 1 | 2 |"));
    }
}
