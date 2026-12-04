package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.cyclonedx.model.component.evidence.Identity.Field;
import org.cyclonedx.model.component.evidence.Method.Technique;
import org.junit.jupiter.api.Test;

class IdentificationViewTest {

    private static Snapshot snap(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return SnapshotReader.from(b.build(), "t");
    }

    private static ViewResult run(Snapshot b, Snapshot a, ViewOptions o) {
        return new IdentificationView().compare(b, a, Matcher.match(b, a), o);
    }

    private static final String P = "pkg:maven/g/a@1";

    @Test
    void hashToManifestShown() {
        ViewResult r = run(snap(lib(P).identity(Field.PURL, 1.0, Technique.HASH_COMPARISON)),
                snap(lib(P).identity(Field.PURL, 0.5, Technique.MANIFEST_ANALYSIS)), ViewOptions.none());
        assertEquals("1 changed", r.summary());
        assertEquals(List.of(List.of("g:a", P + " · hash-comparison · 1.0", P + " · manifest-analysis · 0.5")),
                r.tables().get(0).rows());
    }

    @Test
    void confidenceOnlyHiddenByDefault() {
        Snapshot b = snap(lib(P).identity(Field.PURL, 1.0, Technique.HASH_COMPARISON));
        Snapshot a = snap(lib(P).identity(Field.PURL, 0.8, Technique.HASH_COMPARISON));
        ViewResult hidden = run(b, a, ViewOptions.none());
        assertEquals("no changes", hidden.summary());
        assertTrue(hidden.tables().isEmpty());
        ViewResult shown = run(b, a, new ViewOptions(Map.of("includeConfidence", "true")));
        assertEquals(1, shown.tables().get(0).rows().size());
    }

    @Test
    void reidentifiedAlwaysShown() {
        Snapshot b = snap(lib(P).location("lib/a.jar"));
        Snapshot a = snap(lib("pkg:generic/a.jar?checksum=sha256:abc").location("lib/a.jar"));
        ViewResult r = run(b, a, ViewOptions.none());
        assertEquals(1, r.tables().get(0).rows().size());
        assertEquals("1 changed", r.summary());
    }

    @Test
    void changedFileContentIsNotIdentificationChange() {
        ViewResult r = run(snap(lib("pkg:generic/x.sh?checksum=sha256:aaa").location("bin/x.sh")),
                snap(lib("pkg:generic/x.sh?checksum=sha256:bbb").location("bin/x.sh")), ViewOptions.none());
        assertEquals("no changes", r.summary());
    }

    @Test
    void packageChangeShownWithSameIdentity() {
        // the matcher never pairs different packages outside REIDENTIFIED, so the pair is built by hand
        Snapshot b = snap(lib("pkg:maven/g/a@1?classifier=x").identity(Field.PURL, 1.0, Technique.HASH_COMPARISON));
        Snapshot a = snap(lib("pkg:maven/g/a@1?classifier=y").identity(Field.PURL, 1.0, Technique.HASH_COMPARISON));
        Matching m = new Matching(List.of(new Pair(PairKind.EXACT, b.entries().get(0), a.entries().get(0))),
                List.of(), List.of());
        ViewResult r = new IdentificationView().compare(b, a, m, ViewOptions.none());
        assertEquals(1, r.tables().get(0).rows().size());
    }

    @Test
    void entryWithoutIdentityShowsPurl() {
        ViewResult r = run(snap(lib(P)), snap(lib(P).identity(Field.PURL, 1.0, Technique.HASH_COMPARISON)),
                ViewOptions.none());
        assertEquals(List.of(List.of("g:a", P + " · — · —", P + " · hash-comparison · 1.0")),
                r.tables().get(0).rows());
    }

    @Test
    void entryWithoutPurlOrIdentityIsMissing() {
        ViewResult r = run(snap(TestBoms.bare("a", "1")),
                snap(TestBoms.bare("a", "1").identity(Field.PURL, 1.0, Technique.HASH_COMPARISON)),
                ViewOptions.none());
        assertEquals(List.of(List.of("a", "—", "— · hash-comparison · 1.0")), r.tables().get(0).rows());
    }

    @Test
    void relocatedPackageShown() {
        ViewResult r = run(snap(lib("pkg:maven/old.group/x@1").location("lib/x.jar")),
                snap(lib("pkg:maven/new.group/x@1").location("lib/x.jar")), ViewOptions.none());
        assertEquals(List.of(List.of("new.group:x", "pkg:maven/old.group/x@1 · — · —",
                "pkg:maven/new.group/x@1 · — · —")), r.tables().get(0).rows());
    }
}
