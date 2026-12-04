package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;

import dev.cyberstamp.maven.assembly.sbom.BomReader;

class LocationsViewTest {

    private static Snapshot snap(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return SnapshotReader.from(b.build(), "t");
    }

    private static ViewResult run(Snapshot b, Snapshot a) {
        return new LocationsView().compare(b, a, Matcher.match(b, a), ViewOptions.none());
    }

    private static Table table(ViewResult r, String heading) {
        return r.tables().stream().filter(t -> t.heading().equals(heading)).findFirst().orElse(null);
    }

    @Test
    void droppedPathShown() throws IOException {
        Path file = Path.of("src/test/resources/golden/assembly-golden.cdx.json");
        Snapshot before = SnapshotReader.read(file, "golden");
        Bom bom;
        try (InputStream in = Files.newInputStream(file)) {
            bom = BomReader.readBom(in);
        }
        Component alpha = bom.getComponents().stream().filter(c -> "alpha".equals(c.getName())).findFirst()
                .orElseThrow();
        alpha.getEvidence().getOccurrences().removeIf(o -> "other/alpha.jar".equals(o.getLocation()));
        Snapshot after = SnapshotReader.from(bom, "after");
        ViewResult r = run(before, after);
        assertEquals(List.of(List.of("org.example:alpha", "lib/alpha.jar, other/alpha.jar", "lib/alpha.jar")),
                table(r, "Moved or re-located").rows());
    }

    @Test
    void droppedCopyIsPositionRemoved() {
        Snapshot b = snap(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1")));
        Snapshot a = snap(lib("pkg:maven/g/a@1"));
        ViewResult r = run(b, a);
        List<List<String>> rows = table(r, "Positions removed").rows();
        assertEquals(1, rows.size());
        assertEquals("g:a", rows.get(0).get(0));
        assertTrue(rows.get(0).get(1).startsWith("pkg:maven/g/shade@1 \u203a "), rows.get(0).get(1));
    }

    @Test
    void positionOfNestedEntryWithoutLocations() {
        Snapshot a = snap(lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1")));
        Entry nested = a.entries().stream().filter(e -> "a".equals(e.name())).findFirst().orElseThrow();
        assertEquals("pkg:maven/g/shade@1 \u203a \u2014", LocationsView.position(nested));
    }

    @Test
    void movedShowsNesting() {
        Snapshot b = snap(lib("pkg:maven/g/a@1"));
        Snapshot a = snap(lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1")));
        ViewResult r = run(b, a);
        List<String> row = table(r, "Moved or re-located").rows().get(0);
        assertTrue(row.get(2).contains("pkg:maven/g/shade@1 › "), row.get(2));
        assertNull(table(r, "Positions added"));
    }

    @Test
    void surplusCopyIsPositionAdded() {
        Snapshot b = snap(lib("pkg:maven/g/a@1"));
        Snapshot a = snap(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1")));
        ViewResult r = run(b, a);
        assertEquals(1, table(r, "Positions added").rows().size());
        assertEquals("g:a", table(r, "Positions added").rows().get(0).get(0));
    }

    @Test
    void versionInFileNameIsNotAMove() {
        ViewResult r = run(snap(lib("pkg:maven/g/foo@1.2").location("lib/foo-1.2.jar")),
                snap(lib("pkg:maven/g/foo@1.3").location("lib/foo-1.3.jar")));
        assertEquals("no changes", r.summary());
    }

    @Test
    void nestedChildOfBumpedContainerIsNotAMove() {
        Snapshot b = snap(lib("pkg:maven/g/shade@1.2").location("lib/shade-1.2.jar")
                .child(lib("pkg:maven/g/dep@3.1").location("lib/shade-1.2.jar")));
        Snapshot a = snap(lib("pkg:maven/g/shade@1.3").location("lib/shade-1.3.jar")
                .child(lib("pkg:maven/g/dep@3.1").location("lib/shade-1.3.jar")));
        ViewResult r = run(b, a);
        assertEquals("no changes", r.summary());
    }

    @Test
    void genuineMoveDuringBumpIsReported() {
        ViewResult r = run(snap(lib("pkg:maven/g/foo@1.2").location("lib/foo-1.2.jar")),
                snap(lib("pkg:maven/g/foo@1.3").location("ext/foo-1.3.jar")));
        assertEquals(List.of(List.of("g:foo", "lib/foo-1.2.jar", "ext/foo-1.3.jar")),
                table(r, "Moved or re-located").rows());
    }

    @Test
    void newFileWithSameNameIsNotAPosition() {
        Snapshot b = snap(TestBoms.file("conf/LICENSE").hash("SHA-256", "aa".repeat(32)));
        Snapshot a = snap(TestBoms.file("conf/LICENSE").hash("SHA-256", "aa".repeat(32)),
                TestBoms.file("docs/LICENSE").hash("SHA-256", "bb".repeat(32)));
        ViewResult r = run(b, a);
        assertNull(table(r, "Positions added"));
        assertEquals("no changes", r.summary());
    }
}
