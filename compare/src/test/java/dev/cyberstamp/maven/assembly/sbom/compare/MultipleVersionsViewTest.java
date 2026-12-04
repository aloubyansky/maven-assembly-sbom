package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class MultipleVersionsViewTest {

    private static Snapshot snap(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return SnapshotReader.from(b.build(), "t");
    }

    private static ViewResult run(Snapshot b, Snapshot a) {
        return new MultipleVersionsView().compare(b, a, Matcher.match(b, a), ViewOptions.none());
    }

    private static final String JACKSON = "pkg:maven/com.fasterxml.jackson.core/jackson-databind@";

    @Test
    void newDuplicateFlagged() {
        Snapshot b = snap(lib(JACKSON + "2.17.1").location("lib/jackson-databind.jar"));
        Snapshot a = snap(lib(JACKSON + "2.17.1").location("lib/jackson-databind.jar"),
                lib("pkg:maven/g/foo-shaded@1").location("lib/foo-shaded.jar").child(lib(JACKSON + "2.15.0")));
        ViewResult r = run(b, a);
        List<String> row = r.tables().get(0).rows().get(0);
        assertEquals("com.fasterxml.jackson.core:jackson-databind", row.get(0));
        assertEquals("—", row.get(1));
        assertTrue(row.get(2).contains("2.15.0 at "), row.get(2));
        assertTrue(row.get(2).contains("lib/foo-shaded.jar") || row.get(2).contains("foo-shaded"), row.get(2));
        assertEquals("new", row.get(3));
        assertEquals("1 new, 0 resolved, 0 changed, 0 unchanged", r.summary());
    }

    @Test
    void preExistingDuplicateUnchanged() {
        Snapshot b = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1").child(lib(JACKSON + "2.15.0")));
        Snapshot a = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1").child(lib(JACKSON + "2.15.0")));
        ViewResult r = run(b, a);
        assertEquals("unchanged", r.tables().get(0).rows().get(0).get(3));
    }

    @Test
    void duplicateResolved() {
        Snapshot b = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1").child(lib(JACKSON + "2.15.0")));
        Snapshot a = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1"));
        ViewResult r = run(b, a);
        List<String> row = r.tables().get(0).rows().get(0);
        assertEquals("resolved", row.get(3));
        assertEquals("—", row.get(2));
    }

    @Test
    void changedVersionSet() {
        Snapshot b = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1").child(lib(JACKSON + "2.15.0")));
        Snapshot a = snap(lib(JACKSON + "2.17.1"), lib("pkg:maven/g/s@1").child(lib(JACKSON + "2.14.0")));
        assertEquals("changed", run(b, a).tables().get(0).rows().get(0).get(3));
    }

    @Test
    void noDuplicatesNoChanges() {
        Snapshot s = snap(lib("pkg:maven/g/a@1"));
        assertEquals("no changes", run(s, s).summary());
    }
}
