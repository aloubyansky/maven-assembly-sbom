package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;

class DependenciesViewTest {

    private static ViewResult run(Snapshot b, Snapshot a) {
        return new DependenciesView().compare(b, a, Matcher.match(b, a), ViewOptions.none());
    }

    @Test
    void edgeAdded() {
        Snapshot b = SnapshotReader.from(
                bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1")).build(), "b");
        Snapshot a = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1"))
                .dependsOn("pkg:maven/g/a@1", "pkg:maven/g/b@1").build(), "a");
        ViewResult r = run(b, a);
        assertEquals(1, r.tables().size());
        assertEquals("Edges added", r.tables().get(0).heading());
        assertEquals(List.of(List.of("pkg:maven/g/a@1", "pkg:maven/g/b@1")), r.tables().get(0).rows());
    }

    @Test
    void versionBumpKeepsEdges() {
        Snapshot b = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1"))
                .dependsOn("pkg:maven/g/a@1", "pkg:maven/g/b@1").build(), "b");
        Snapshot a = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@2"))
                .dependsOn("pkg:maven/g/a@1", "pkg:maven/g/b@2").build(), "a");
        assertEquals("no changes", run(b, a).summary());
    }

    @Test
    void edgeRemoved() {
        Snapshot b = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1"))
                .dependsOn("pkg:maven/g/a@1", "pkg:maven/g/b@1").build(), "b");
        Snapshot a = SnapshotReader.from(
                bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1")).build(), "a");
        assertEquals("Edges removed", run(b, a).tables().get(0).heading());
    }

    @Test
    void subjectVersionChangeKeepsRootEdges() {
        Snapshot b = SnapshotReader.from(bom().subject(lib("pkg:maven/g/app@1")).component(lib("pkg:maven/g/a@1"))
                .dependsOn("pkg:maven/g/app@1", "pkg:maven/g/a@1").build(), "b");
        Snapshot a = SnapshotReader.from(bom().subject(lib("pkg:maven/g/app@2")).component(lib("pkg:maven/g/a@1"))
                .dependsOn("pkg:maven/g/app@2", "pkg:maven/g/a@1").build(), "a");
        assertEquals("no changes", run(b, a).summary());
    }

    @Test
    void addedEdgeShowsAfterLabels() {
        Snapshot b = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@1")).component(lib("pkg:maven/g/b@1"))
                .dependsOn("pkg:maven/g/a@1", "pkg:maven/g/b@1").build(), "b");
        Snapshot a = SnapshotReader.from(bom().component(lib("pkg:maven/g/a@2")).component(lib("pkg:maven/g/b@2"))
                .component(lib("pkg:maven/g/c@1")).dependsOn("pkg:maven/g/a@2", "pkg:maven/g/b@2", "pkg:maven/g/c@1")
                .build(), "a");
        ViewResult r = run(b, a);
        assertEquals(List.of(List.of("pkg:maven/g/a@2", "pkg:maven/g/c@1")), r.tables().get(0).rows());
    }
}
