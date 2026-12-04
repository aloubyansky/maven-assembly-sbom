package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditorTest {

    @TempDir
    Path tmp;

    private AuditResult audit(Map<String, String> files, TestBoms.BomBuilder bom, String sbomPath) throws IOException {
        Path zip = DistFixtures.zip(tmp.resolve("d.zip"), files);
        try (Distribution d = Distribution.open(zip)) {
            return Auditor.audit(SnapshotReader.from(bom.build(), "sbom"), d, sbomPath);
        }
    }

    @Test
    void cleanDistributionHasNoFindings() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A", "demo-1.0/bom.cdx.json", "{}"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar")
                        .hash("SHA-256", DistFixtures.sha256("A"))),
                "demo-1.0/bom.cdx.json");
        assertTrue(r.missingLocations().isEmpty());
        assertTrue(r.hashMismatches().isEmpty());
        assertTrue(r.unrecordedFiles().isEmpty());
        assertEquals(1, r.checkedComponents());
        assertEquals("0 missing, 0 hash mismatches, 0 unrecorded, 0 not checkable", r.toViewResult("x").summary());
    }

    @Test
    void noBaseDirButSingleTopLevelDir() throws IOException {
        AuditResult r = audit(Map.of("lib/a.jar", "A"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar")), null);
        assertTrue(r.missingLocations().isEmpty());
        assertTrue(r.unrecordedFiles().isEmpty());
    }

    @Test
    void missingLocationReported() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A"), TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar").location("lib/b.jar")), null);
        assertEquals(List.of("lib/b.jar"), r.missingLocations());
    }

    @Test
    void hashMismatchReported() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A"), TestBoms.bom().component(
                TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar").hash("SHA-256", "00ff")), null);
        assertEquals(List.of(List.of("lib/a.jar", "SHA-256", "00ff", DistFixtures.sha256("A"))), r.hashMismatches());
    }

    @Test
    void nestedComponentSharingParentLocationNotHashChecked() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/alpha.jar", "A"), TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/alpha@1").location("lib/alpha.jar")
                        .hash("SHA-256", DistFixtures.sha256("A"))
                        .child(TestBoms.lib("pkg:maven/com.bundled/shaded-dep@1").location("lib/alpha.jar")
                                .hash("SHA-256", "00ff"))),
                null);
        assertTrue(r.hashMismatches().isEmpty());
    }

    @Test
    void unrecordedFileReported() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A", "demo-1.0/extra.txt", "E"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar")), null);
        assertEquals(List.of("extra.txt"), r.unrecordedFiles());
    }

    @Test
    void embeddedSbomNotUnrecorded() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A", "demo-1.0/bom.cdx.json", "{}"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar")),
                "demo-1.0/bom.cdx.json");
        assertTrue(r.unrecordedFiles().isEmpty());
    }

    @Test
    void componentWithoutLocationCountsAsNotCheckable() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/a.jar", "A"), TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar"))
                .component(TestBoms.lib("pkg:maven/g/b@1")), null);
        assertEquals(1, r.notCheckable());
        assertEquals(1, r.checkedComponents());
    }

    @Test
    void explodedArchiveDirectoryLocation() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/webapps/app.war/WEB-INF/lib/x.jar", "X",
                "demo-1.0/webapps/app.war/WEB-INF/web.xml", "W", "demo-1.0/webapps/app.war/index.html", "I",
                "demo-1.0/lib/a.jar", "A", "demo-1.0/webapps/app.war-old/x", "O"),
                TestBoms.bom()
                        .component(TestBoms.lib("pkg:maven/g/app@1?type=war").location("webapps/app.war/")
                                .hash("SHA-256", "00ff")
                                .child(TestBoms.lib("pkg:maven/g/x@1").location("webapps/app.war/WEB-INF/lib/x.jar")
                                        .hash("SHA-256", DistFixtures.sha256("X"))))
                        .component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar"))
                        .component(TestBoms.lib("pkg:maven/g/gone@1?type=war").location("webapps/gone.war/")),
                null);
        assertEquals(List.of("webapps/gone.war/"), r.missingLocations());
        assertTrue(r.hashMismatches().isEmpty(), r.hashMismatches().toString());
        assertEquals(List.of("webapps/app.war-old/x"), r.unrecordedFiles());
    }

    @Test
    void rootDirectoryLocationCoversEverything() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/a.txt", "A", "demo-1.0/b/c.txt", "C"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/app@1?type=war").location("")
                        .hash("SHA-256", "00ff")),
                null);
        assertTrue(r.missingLocations().isEmpty(), r.missingLocations().toString());
        assertTrue(r.hashMismatches().isEmpty(), r.hashMismatches().toString());
        assertTrue(r.unrecordedFiles().isEmpty(), r.unrecordedFiles().toString());
    }

    @Test
    void nestedComponentSharingGrandparentLocationNotHashChecked() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/lib/alpha.jar", "A"), TestBoms.bom()
                .component(TestBoms.lib("pkg:maven/g/alpha@1").location("lib/alpha.jar")
                        .hash("SHA-256", DistFixtures.sha256("A"))
                        .child(TestBoms.lib("pkg:maven/g/mid@1")
                                .child(TestBoms.lib("pkg:maven/g/deep@1").location("lib/alpha.jar")
                                        .hash("SHA-256", "00ff")))),
                null);
        assertTrue(r.hashMismatches().isEmpty(), r.hashMismatches().toString());
    }

    @Test
    void reportShape() throws IOException {
        AuditResult r = audit(Map.of("demo-1.0/extra", "E"),
                TestBoms.bom().component(TestBoms.lib("pkg:maven/g/a@1").location("lib/a.jar")), null);
        Report rep = Auditor.report("dist", r,
                new InputInfo("sbom", "d.zip!/demo-1.0/bom.cdx.json", "pkg:maven/g/d@1", "tool 1"));
        assertEquals(List.of(new InputInfo("distribution", r.distribution(), null, null),
                new InputInfo("sbom", "d.zip!/demo-1.0/bom.cdx.json", "pkg:maven/g/d@1", "tool 1")), rep.inputs());
        assertEquals("SBOM audit", rep.title());
        assertEquals("Audit (dist)", rep.results().get(0).title());
        assertEquals("1 missing, 0 hash mismatches, 1 unrecorded, 0 not checkable", rep.results().get(0).summary());
    }
}
