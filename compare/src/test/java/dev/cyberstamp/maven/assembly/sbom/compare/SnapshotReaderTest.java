package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

class SnapshotReaderTest {

    private static Snapshot golden() throws IOException {
        return SnapshotReader.read(Path.of("src/test/resources/golden/assembly-golden.cdx.json"), "golden");
    }

    private static Entry byName(Snapshot s, String name) {
        return s.entries().stream().filter(e -> e.name().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void readsGoldenAsFlatEntries() throws IOException {
        Snapshot s = golden();
        assertEquals(4, s.entries().size());

        Entry alpha = byName(s, "alpha");
        assertEquals(Set.of("lib/alpha.jar", "other/alpha.jar"), alpha.locations());
        assertEquals(new Identity("purl", 1.0, List.of("hash-comparison")), alpha.identity());
        assertEquals("library", alpha.type());
        assertEquals("maven", alpha.purlType());
        assertEquals("org.example", alpha.namespace());
        assertEquals("1.0", alpha.version());
        assertEquals("aa".repeat(32), alpha.hashes().get("SHA-256"));
        assertEquals(Set.of("Apache-2.0"), alpha.licenses());
        assertTrue(alpha.nestingPath().isEmpty());
        assertTrue(alpha.ancestorLocations().isEmpty());

        Entry shaded = byName(s, "shaded-dep");
        assertEquals(List.of("pkg:maven/org.example/alpha@1.0"), shaded.nestingPath());
        assertTrue(shaded.ancestorLocations().contains("lib/alpha.jar"));

        assertEquals(Set.of("(MIT OR Apache-2.0)"), byName(s, "beta").licenses());
        assertTrue(byName(s, "launcher.sh").isFile());
        assertFalse(alpha.isFile());
    }

    @Test
    void metadataIsNotAnEntry() throws IOException {
        Snapshot s = golden();
        assertEquals("pkg:maven/org.example/demo-dist@1.0.0?classifier=dist&type=zip", s.subject());
        assertEquals("assembly-sbom-core 0.0.0-golden", s.tool());
        assertTrue(s.entries().stream().noneMatch(e -> e.name().equals("demo-dist")));
        assertEquals("golden", s.source());
    }

    @Test
    void edgesUseLabelsNotBomRefs() throws IOException {
        byte[] json = TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/a@1").ref("r1"))
                .component(TestBoms.lib("pkg:maven/g/b@2").ref("r2"))
                .dependsOn("r1", "r2")
                .json();
        Snapshot s = SnapshotReader.read(json, "x");
        assertEquals(Set.of(new Edge("pkg:maven/g/a@1", "pkg:maven/g/b@2")), s.edges());
    }

    @Test
    void toleratesBareComponents() throws IOException {
        Snapshot s = SnapshotReader.from(TestBoms.bom().component(TestBoms.bare("thing", "1.2")).build(), "bare");
        Entry e = s.entries().get(0);
        assertTrue(e.licenses().isEmpty());
        assertTrue(e.hashes().isEmpty());
        assertTrue(e.locations().isEmpty());
        assertNull(e.identity());
        assertNull(e.purl());
        assertEquals("thing@1.2", e.label());
        assertNull(s.subject());
        assertNull(s.tool());
        assertNotNull(e.packageKey());
    }

    @Test
    void qualifiersCanonicalAndChecksumDropped() {
        Entry a = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1?type=jar&classifier=x"))
                .build(), "a").entries().get(0);
        Entry b = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1?classifier=x&type=jar"))
                .build(), "b").entries().get(0);
        assertEquals(a.packageKey(), b.packageKey());
        assertEquals("classifier=x", a.qualifiers());

        Entry f = SnapshotReader.from(TestBoms.bom()
                .component(TestBoms.lib("pkg:generic/x.sh?checksum=sha256:aa")).build(), "f").entries().get(0);
        assertEquals("", f.qualifiers());
        assertTrue(f.isFile());
    }

    @Test
    void mavenJarTypeQualifierDropped() {
        Entry plain = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1")).build(), "p")
                .entries().get(0);
        Entry typed = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1?type=jar"))
                .build(), "t").entries().get(0);
        assertEquals(plain.packageKey(), typed.packageKey());
        assertEquals("", typed.qualifiers());
        Entry war = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1?type=war"))
                .build(), "w").entries().get(0);
        assertEquals("type=war", war.qualifiers());
        Entry other = SnapshotReader.from(TestBoms.bom().component(TestBoms.lib("pkg:npm/a@1?type=jar"))
                .build(), "o").entries().get(0);
        assertEquals("type=jar", other.qualifiers());
    }

    @Test
    void ancestorLocationsUnionAlongNestingChain() {
        Snapshot s = SnapshotReader.from(TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/top@1").location("lib/top.jar")
                        .child(TestBoms.lib("pkg:maven/g/mid@1").location("lib/top.jar!/mid.jar")
                                .child(TestBoms.lib("pkg:maven/g/deep@1").location("lib/deep.jar"))))
                .build(), "a");
        assertEquals(Set.of("lib/top.jar", "lib/top.jar!/mid.jar"), byName(s, "deep").ancestorLocations());
        assertEquals(Set.of("lib/top.jar"), byName(s, "mid").ancestorLocations());
    }

    @Test
    void subjectLabelWithoutQualifiers() throws IOException {
        assertEquals("pkg:maven/org.example/demo-dist@1.0.0", golden().subjectLabel());
    }

    @Test
    void unparseableNamesSource() {
        IOException e = assertThrows(IOException.class, () -> SnapshotReader.read("nope".getBytes(), "before"));
        assertTrue(e.getMessage().contains("before"));
    }

    @Test
    void invalidPurlFallsBackToGroupNameVersion() {
        var c = TestBoms.bare("lib", "3.0").build();
        c.setGroup("org.fallback");
        c.setPurl("not a purl");
        Entry e = SnapshotReader.from(new org.cyclonedx.model.Bom() {
            {
                setComponents(List.of(c));
            }
        }, "f").entries().get(0);
        assertNull(e.purl());
        assertEquals("org.fallback", e.namespace());
        assertEquals("lib", e.name());
        assertEquals("3.0", e.version());
        assertEquals("lib@3.0", e.label());
    }

    @Test
    void licenseNameAndExpressionFallbacks() {
        Entry named = SnapshotReader.from(TestBoms.bom().component(TestBoms.bare("x", "1")
                .licenseName("Custom License")).build(), "l").entries().get(0);
        assertEquals(Set.of("Custom License"), named.licenses());
        Entry expr = SnapshotReader.from(TestBoms.bom().component(TestBoms.bare("y", "1")
                .licenseExpr("MIT OR GPL-2.0")).build(), "l").entries().get(0);
        assertEquals(Set.of("MIT OR GPL-2.0"), expr.licenses());
    }

    @Test
    void legacyToolsProduceToolString() {
        var bom = TestBoms.bom().build();
        var tool = new org.cyclonedx.model.Tool();
        tool.setName("legacy-gen");
        tool.setVersion("2.1");
        bom.getMetadata().setTools(List.of(tool));
        assertEquals("legacy-gen 2.1", SnapshotReader.from(bom, "t").tool());
    }

    @Test
    void entryCollectionsAreImmutable() throws IOException {
        Entry alpha = byName(golden(), "alpha");
        assertThrows(UnsupportedOperationException.class, () -> alpha.locations().add("x"));
        assertThrows(UnsupportedOperationException.class, () -> alpha.hashes().put("a", "b"));
        assertThrows(UnsupportedOperationException.class, () -> alpha.licenses().add("x"));
    }
}
