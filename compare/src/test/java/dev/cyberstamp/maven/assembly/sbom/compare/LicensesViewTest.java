package dev.cyberstamp.maven.assembly.sbom.compare;

import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.bom;
import static dev.cyberstamp.maven.assembly.sbom.compare.TestBoms.lib;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class LicensesViewTest {

    private static Snapshot snap(TestBoms.CompBuilder... cs) {
        TestBoms.BomBuilder b = bom();
        for (TestBoms.CompBuilder c : cs) {
            b.component(c);
        }
        return SnapshotReader.from(b.build(), "t");
    }

    private static ViewResult run(Snapshot b, Snapshot a, ViewOptions o) {
        return new LicensesView().compare(b, a, Matcher.match(b, a), o);
    }

    @Test
    void expressionReorderIgnoredByDefault() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1").licenseExpr("(MIT OR Apache-2.0)")),
                snap(lib("pkg:maven/g/a@1").licenseExpr("(Apache-2.0 OR MIT)")), ViewOptions.none());
        assertEquals("no changes", r.summary());
        assertTrue(r.tables().isEmpty());
    }

    @Test
    void expressionReorderShownWhenNotNormalized() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1").licenseExpr("(MIT OR Apache-2.0)")),
                snap(lib("pkg:maven/g/a@1").licenseExpr("(Apache-2.0 OR MIT)")),
                new ViewOptions(Map.of("normalizeExpressions", "false")));
        assertEquals("1 changed", r.summary());
        assertEquals(List.of(List.of("g:a", "(MIT OR Apache-2.0)", "(Apache-2.0 OR MIT)", "changed")),
                r.tables().get(0).rows());
    }

    @Test
    void lostLicense() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1").license("Apache-2.0")), snap(lib("pkg:maven/g/a@1")),
                ViewOptions.none());
        assertEquals(List.of(List.of("g:a", "Apache-2.0", "—", "lost")), r.tables().get(0).rows());
    }

    @Test
    void gainedLicense() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1")), snap(lib("pkg:maven/g/a@1").license("MIT")),
                ViewOptions.none());
        assertEquals(List.of(List.of("g:a", "—", "MIT", "gained")), r.tables().get(0).rows());
    }

    @Test
    void newComponentWithoutLicenseListed() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1").license("MIT")),
                snap(lib("pkg:maven/g/a@1").license("MIT"), lib("pkg:maven/g/b@1"),
                        lib("pkg:maven/g/c@1").license("MIT")),
                ViewOptions.none());
        assertEquals("1 new without a license", r.summary());
        assertEquals("New components without a license", r.tables().get(0).heading());
        assertEquals(List.of(List.of("g:b")), r.tables().get(0).rows());
    }

    @Test
    void withExceptionKeptAsTokens() {
        ViewResult same = run(
                snap(lib("pkg:maven/g/a@1").licenseExpr("(MIT OR GPL-2.0 WITH Classpath-exception-2.0)")),
                snap(lib("pkg:maven/g/a@1").licenseExpr("(GPL-2.0 WITH Classpath-exception-2.0 OR MIT)")),
                ViewOptions.none());
        assertEquals("no changes", same.summary());
        ViewResult diff = run(
                snap(lib("pkg:maven/g/a@1").licenseExpr("GPL-2.0 WITH Classpath-exception-2.0")),
                snap(lib("pkg:maven/g/a@1").licenseExpr("GPL-2.0")), ViewOptions.none());
        assertEquals("1 changed", diff.summary());
    }

    @Test
    void newComponentAtSeveralPositionsListedOnce() {
        ViewResult r = run(snap(lib("pkg:maven/g/a@1").license("MIT")),
                snap(lib("pkg:maven/g/a@1").license("MIT"), lib("pkg:maven/g/b@1").location("lib/b.jar"),
                        lib("pkg:maven/g/s@1").license("MIT").child(lib("pkg:maven/g/b@1"))),
                ViewOptions.none());
        assertEquals("1 new without a license", r.summary());
        assertEquals(List.of(List.of("g:b")), r.tables().get(0).rows());
    }
}
