package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.file;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;

import org.cyclonedx.model.Bom;
import org.junit.jupiter.api.Test;

class MatcherTest {

    private static Snapshot snap(Bom bom) {
        return SnapshotReader.from(bom, "t");
    }

    private static Snapshot golden() throws IOException {
        return SnapshotReader.read(Path.of("src/test/resources/golden/assembly-golden.cdx.json"), "golden");
    }

    private static Bom single(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return b.build();
    }

    private static void assertKinds(Matching m, PairKind... kinds) {
        assertEquals(kinds.length, m.pairs().size());
        for (int i = 0; i < kinds.length; i++) {
            assertEquals(kinds[i], m.pairs().get(i).kind());
        }
    }

    @Test
    void identicalSnapshotsPairExactly() throws IOException {
        Matching m = Matcher.match(golden(), golden());
        assertKinds(m, PairKind.EXACT, PairKind.EXACT, PairKind.EXACT, PairKind.EXACT);
        assertTrue(m.added().isEmpty());
        assertTrue(m.removed().isEmpty());
    }

    @Test
    void reorderedAndRebombedIsExact() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/b@1")));
        Snapshot a = snap(single(lib("pkg:maven/g/b@1").ref("zz"), lib("pkg:maven/g/a@1").ref("yy")));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.EXACT, PairKind.EXACT);
        assertEquals("a", m.pairs().get(0).before().name());
        assertEquals("a", m.pairs().get(0).after().name());
        assertTrue(m.added().isEmpty() && m.removed().isEmpty());
    }

    @Test
    void movedIntoShadedJarIsMoved() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1")));
        Snapshot a = snap(single(lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1"))));
        Matching m = Matcher.match(b, a);
        assertEquals(PairKind.MOVED, m.pairs().get(0).kind());
        assertEquals(1, m.pairs().size());
        assertEquals(1, m.added().size());
        assertEquals("shade", m.added().get(0).name());
    }

    @Test
    void extraCopyIsSurplusNotPaired() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1")));
        Snapshot a = snap(single(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/shade@1").child(lib("pkg:maven/g/a@1"))));
        Matching m = Matcher.match(b, a);
        assertEquals(PairKind.EXACT, m.pairs().get(0).kind());
        Entry nested = m.added().stream().filter(e -> !e.nestingPath().isEmpty()).findFirst().orElseThrow();
        assertTrue(m.presentBefore(nested));
        assertEquals(2, m.added().size());
    }

    @Test
    void versionBump() {
        Matching m = Matcher.match(snap(single(lib("pkg:maven/g/a@1"))), snap(single(lib("pkg:maven/g/a@2"))));
        assertKinds(m, PairKind.VERSION_CHANGED);

        Matching m2 = Matcher.match(snap(single(lib("pkg:maven/g/a@1"), lib("pkg:maven/g/a@2"))),
                snap(single(lib("pkg:maven/g/a@3"), lib("pkg:maven/g/a@4"))));
        assertTrue(m2.pairs().isEmpty());
        assertEquals(2, m2.added().size());
        assertEquals(2, m2.removed().size());
    }

    @Test
    void jarDroppedToFileIsReidentified() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1").location("lib/a.jar")));
        Snapshot a = snap(single(lib("pkg:generic/a.jar?checksum=sha256:abc").location("lib/a.jar")));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.REIDENTIFIED);
    }

    @Test
    void fileContentChangeIsPaired() {
        Snapshot b = snap(single(lib("pkg:generic/x.sh?checksum=sha256:aaa").location("bin/x.sh")));
        Snapshot a = snap(single(lib("pkg:generic/x.sh?checksum=sha256:bbb").location("bin/x.sh")));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.FILE);
    }

    @Test
    void fileComponentsWithoutPurlArePairedByLocation() {
        Matching m = Matcher.match(snap(single(file("bin/y.sh").hash("SHA-256", "aa".repeat(32)))),
                snap(single(file("bin/y.sh").hash("SHA-256", "bb".repeat(32)))));
        assertEquals(1, m.pairs().size());
        assertEquals(PairKind.FILE, m.pairs().get(0).kind());
    }

    @Test
    void multiLocationStaysOneEntry() {
        Snapshot b = snap(single(lib("pkg:maven/g/alpha@1").location("lib/alpha.jar").location("other/alpha.jar")));
        Snapshot a = snap(single(lib("pkg:maven/g/alpha@1").location("lib/alpha.jar")));
        assertKinds(Matcher.match(b, a), PairKind.EXACT);
    }

    @Test
    void reorderedDuplicatesPairByLocation() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1").ref("x").location("lib/a.jar"),
                lib("pkg:maven/g/a@1").ref("y").location("other/a.jar")));
        Snapshot a = snap(single(lib("pkg:maven/g/a@1").ref("y").location("other/a.jar"),
                lib("pkg:maven/g/a@1").ref("x").location("lib/a.jar")));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.EXACT, PairKind.EXACT);
        for (Pair p : m.pairs()) {
            assertEquals(p.before().locations(), p.after().locations());
        }
    }

    @Test
    void movedPrefersIntersectingLocationsWithUnequalCounts() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1").location("p1/a.jar")));
        Snapshot a = snap(single(lib("pkg:maven/g/s1@1").child(lib("pkg:maven/g/a@1").location("p2/a.jar")),
                lib("pkg:maven/g/s2@1").child(lib("pkg:maven/g/a@1").location("p1/a.jar"))));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.MOVED);
        assertEquals(java.util.Set.of("p1/a.jar"), m.pairs().get(0).after().locations());
        assertEquals(3, m.added().size());
    }

    @Test
    void locationlessFilesPairByNameAndNesting() {
        Matching m = Matcher.match(snap(single(lib("pkg:generic/x.sh?checksum=sha256:aaa"))),
                snap(single(lib("pkg:generic/x.sh?checksum=sha256:bbb"))));
        assertKinds(m, PairKind.FILE);
    }

    @Test
    void sameFileAtNewLocationIsAddedAndRemoved() {
        Matching m = Matcher.match(snap(single(lib("pkg:generic/x.sh?checksum=sha256:aaa").location("bin/x.sh"))),
                snap(single(lib("pkg:generic/x.sh?checksum=sha256:aaa").location("sbin/x.sh"))));
        assertTrue(m.pairs().isEmpty());
        assertEquals(1, m.added().size());
        assertEquals(1, m.removed().size());
    }

    @Test
    void fileBecomingPackageIsReidentified() {
        Snapshot b = snap(single(lib("pkg:generic/a.jar?checksum=sha256:abc").location("lib/a.jar")));
        Snapshot a = snap(single(lib("pkg:maven/g/a@1").location("lib/a.jar")));
        assertKinds(Matcher.match(b, a), PairKind.REIDENTIFIED);
    }

    @Test
    void relocatedPackageAtSameLocationIsReidentified() {
        Snapshot b = snap(single(lib("pkg:maven/old.group/x@1").location("lib/x.jar")));
        Snapshot a = snap(single(lib("pkg:maven/new.group/x@1").location("lib/x.jar")));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.REIDENTIFIED);
        assertTrue(m.added().isEmpty() && m.removed().isEmpty());
    }

    @Test
    void siblingsSharingContainerLocationAreNotCrossPaired() {
        Snapshot b = snap(single(lib("pkg:maven/g/shade@1").location("lib/shade.jar")
                .child(lib("pkg:maven/g/a@1").location("lib/shade.jar"))));
        Snapshot a = snap(single(lib("pkg:maven/g/shade@1").location("lib/shade.jar")
                .child(lib("pkg:maven/g/b@1").location("lib/shade.jar"))));
        Matching m = Matcher.match(b, a);
        assertKinds(m, PairKind.EXACT);
        assertEquals("b", m.added().get(0).name());
        assertEquals("a", m.removed().get(0).name());
    }

    @Test
    void ambiguousVersionsAtSameLocationPairAsVersionChanges() {
        Snapshot b = snap(single(lib("pkg:maven/g/a@1").location("lib/a-1.jar"),
                lib("pkg:maven/g/a@2").location("other/a-2.jar")));
        Snapshot a = snap(single(lib("pkg:maven/g/a@1.1").location("lib/a-1.jar"),
                lib("pkg:maven/g/a@2.1").location("other/a-2.jar")));
        assertKinds(Matcher.match(b, a), PairKind.VERSION_CHANGED, PairKind.VERSION_CHANGED);
    }
}
