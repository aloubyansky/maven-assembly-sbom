package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class InventoryViewTest {

    private static Snapshot snap(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return SnapshotReader.from(b.build(), "t");
    }

    private static ViewResult run(Snapshot b, Snapshot a, ViewOptions o) {
        return new InventoryView().compare(b, a, Matcher.match(b, a), o);
    }

    private static Table table(ViewResult r, String heading) {
        return r.tables().stream().filter(t -> t.heading().equals(heading)).findFirst().orElse(null);
    }

    @Test
    void versionBumpShown() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1")), snap(lib("pkg:maven/g/a@2")), ViewOptions.none());
        assertEquals("1 version changes", r.summary());
        assertEquals(List.of(List.of("library", "g:a", "1", "2")), table(r, "Version changes").rows());
    }

    @Test
    void surplusCopyNotAnAddition() {
        Snapshot b = snap(lib("pkg:maven/g/a@1"));
        Snapshot a = snap(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1")));
        ViewResult r = run(b, a, ViewOptions.none());
        Table added = table(r, "Added");
        assertEquals(List.of(List.of("library", "g:shade", "1")), added.rows());
    }

    @Test
    void removedRow() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/b@2")), snap(lib("pkg:maven/g/a@1")),
                ViewOptions.none());
        assertEquals("1 removed", r.summary());
        assertEquals(List.of(List.of("library", "g:b", "2")), table(r, "Removed").rows());
    }

    @Test
    void reidentifiedRow() {
        Snapshot b = snap(lib("pkg:maven/g/a@1").location("lib/a.jar"));
        Snapshot a = snap(lib("pkg:generic/a.jar?checksum=sha256:abc").location("lib/a.jar"));
        ViewResult r = run(b, a, ViewOptions.none());
        assertEquals(List.of(List.of("lib/a.jar", "library pkg:maven/g/a@1", "file a.jar")),
                table(r, "Re-identified").rows());
        assertEquals("1 re-identified", r.summary());
    }

    @Test
    void includeFilesFalseHidesFiles() {
        Snapshot b = snap(lib("pkg:generic/x.sh?checksum=sha256:aaa").location("bin/x.sh"));
        Snapshot a = snap(lib("pkg:generic/x.sh?checksum=sha256:bbb").location("bin/x.sh"),
                lib("pkg:generic/y.sh?checksum=sha256:ccc").location("bin/y.sh"));
        ViewResult shown = run(b, a, ViewOptions.none());
        assertEquals("1 added, 1 files changed", shown.summary());
        assertEquals(List.of(List.of("file", "bin/y.sh", "—")), table(shown, "Added").rows());
        ViewResult hidden = run(b, a, new ViewOptions(Map.of("includeFiles", "false")));
        assertEquals("no changes", hidden.summary());
        assertTrue(hidden.tables().isEmpty());
    }

    @Test
    void identicalIsNoChanges() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1")), snap(lib("pkg:maven/g/a@1")), ViewOptions.none());
        assertEquals("no changes", r.summary());
        assertTrue(r.tables().isEmpty());
    }

    @Test
    void newFileWithSameNameIsAdded() {
        Snapshot b = snap(TestBoms.file("conf/LICENSE").hash("SHA-256", "aa".repeat(32)));
        Snapshot a = snap(TestBoms.file("conf/LICENSE").hash("SHA-256", "aa".repeat(32)),
                TestBoms.file("docs/LICENSE").hash("SHA-256", "bb".repeat(32)));
        ViewResult r = run(b, a, ViewOptions.none());
        assertEquals(List.of(List.of("file", "docs/LICENSE", "—")), table(r, "Added").rows());
        ViewResult back = run(a, b, ViewOptions.none());
        assertEquals(List.of(List.of("file", "docs/LICENSE", "—")), table(back, "Removed").rows());
    }

    @Test
    void addedAtSeveralPositionsListedOnce() {
        Snapshot b = snap(lib("pkg:maven/g/a@1"));
        Snapshot a = snap(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/n@1").location("lib/n.jar"),
                lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/n@1")));
        ViewResult r = run(b, a, ViewOptions.none());
        assertEquals(List.of(List.of("library", "g:n", "1"), List.of("library", "g:shade", "1")),
                table(r, "Added").rows());
        assertEquals("2 added", r.summary());
        ViewResult back = run(a, b, ViewOptions.none());
        assertEquals(List.of(List.of("library", "g:n", "1"), List.of("library", "g:shade", "1")),
                table(back, "Removed").rows());
    }

    @Test
    void relocatedPackageListedAsReidentified() {
        ViewResult r = run(snap(lib("pkg:maven/old.group/x@1").location("lib/x.jar")),
                snap(lib("pkg:maven/new.group/x@1").location("lib/x.jar")), ViewOptions.none());
        assertEquals(List.of(List.of("lib/x.jar", "library pkg:maven/old.group/x@1",
                "library pkg:maven/new.group/x@1")), table(r, "Re-identified").rows());
        assertEquals("1 re-identified", r.summary());
    }
}
