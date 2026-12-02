package dev.cyberstamp.maven.assembly.sbom;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

class ComponentModelTest {

    @Test
    void packageComponentOfDefaultsEmptyCollections() {
        PackageComponent pc = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), "lib/foo.jar", "abc123");
        assertEquals("pkg:maven/org.example/foo@1.0", pc.ref().toPurl().toString());
        assertEquals("lib/foo.jar", pc.archivePath());
        assertEquals("abc123", pc.hash());
        assertTrue(pc.licenses().isEmpty());
        assertTrue(pc.nested().isEmpty());
    }

    private static final ArtifactCoords X = ArtifactCoords.of("org.example", "x", "1.0");
    private static final ArtifactCoords Y = ArtifactCoords.of("org.example", "y", "1.0");

    @Test
    void equalCopiesGetDistinctIds() {
        PackageComponent a = PackageComponent.of(X, "lib/x.jar", "h");
        PackageComponent b = PackageComponent.of(X, "lib/x.jar", "h");
        assertNotEquals(a.id(), b.id());
        assertNotEquals(a, b);
    }

    @Test
    void withMethodsKeepTheId() {
        PackageComponent a = PackageComponent.of(X, "lib/x.jar", "h");
        assertEquals(a.id(), a.withLicenses(List.of(LicenseInfo.spdx("MIT", null))).id());
        assertEquals(a.id(), a.withNested(List.of(PackageComponent.of(Y, null, null))).id());
    }

    @Test
    void explicitIdIsKept() {
        ComponentId id = ComponentId.generate();
        assertEquals(id, new PackageComponent(X, null, null, List.of(), List.of(), true, null, id).id());
        assertEquals(id, new FileComponent("a.txt", "h", List.of(), id).id());
    }

    @Test
    void fileComponentGetsAnIdWhenNoneIsGiven() {
        assertNotEquals(new FileComponent("a.txt", "h", List.of()).id(),
                new FileComponent("a.txt", "h", List.of()).id());
    }

    @Test
    void legacyEntryPointsHaveNoIdentification() {
        ArtifactCoords coords = ArtifactCoords.of("org.example", "foo", "1.0");
        assertNull(new PackageComponent(coords, null, null, List.of(), List.of()).identification());
        assertNull(new PackageComponent(coords, null, null, List.of(), List.of(), false).identification());
        assertNull(PackageComponent.of(coords, null, null).identification());
        assertNull(PackageComponent.of(coords, null, null, false).identification());
    }

    @Test
    void identificationSurvivesWithLicensesAndWithNested() {
        PackageComponent pc = PackageComponent.of(ArtifactCoords.of("org.example", "foo", "1.0"),
                "lib/foo.jar", "abc123", true, Identification.hashMatch());
        PackageComponent enriched = pc
                .withLicenses(List.of(LicenseInfo.spdx("MIT", null)))
                .withNested(List.of(PackageComponent.of(ArtifactCoords.of("g", "n", "1"), null, null)));
        assertEquals(Identification.hashMatch(), enriched.identification());
    }

    @Test
    void packageComponentRequiresRef() {
        assertThrows(NullPointerException.class,
                () -> new PackageComponent(null, null, null, List.of(), List.of()));
    }

    @Test
    void packageComponentCopiesAndCanNest() {
        PackageComponent child = PackageComponent.of(
                ArtifactCoords.of("org.eclipse.angus", "angus-core", "2.0.5"), null, null);
        PackageComponent parent = new PackageComponent(
                ArtifactCoords.of("org.eclipse.angus", "angus-mail", "2.0.5"),
                "lib/angus-mail.jar", "hash",
                List.of(LicenseInfo.spdx("EPL-2.0")),
                List.of(child));
        assertEquals(1, parent.nested().size());
        assertSame(child, parent.nested().get(0));
        assertEquals("EPL-2.0", parent.licenses().get(0).spdxId());
    }

    @Test
    void packageComponentListsAreImmutable() {
        PackageComponent pc = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), null, null);
        assertThrows(UnsupportedOperationException.class, () -> pc.nested().add(pc));
    }

    @Test
    void fileComponentHasNoLicensesAndRequiresPath() {
        FileComponent fc = new FileComponent("bin/launcher", "deadbeef", List.of());
        assertEquals("bin/launcher", fc.archivePath());
        assertEquals("deadbeef", fc.hash());
        assertTrue(fc.licenses().isEmpty());
        assertThrows(NullPointerException.class, () -> new FileComponent(null, null, List.of()));
    }

    @Test
    void dependenciesKnownDefaultsTrueAndIsSettable() {
        PackageComponent known = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), null, null);
        assertTrue(known.dependenciesKnown());

        PackageComponent unknown = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), null, null, false);
        assertFalse(unknown.dependenciesKnown());
    }

    @Test
    void withersReturnSameInstanceWhenUnchanged() {
        PackageComponent pc = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), null, null, false);
        // No licenses / no nested → replacing with empty is a no-op, no allocation.
        assertSame(pc, pc.withLicenses(List.of()));
        assertSame(pc, pc.withNested(List.of()));
        assertSame(pc, pc.withLicenses(null));
        assertSame(pc, pc.withNested(null));
        // Same list instance → no-op.
        assertSame(pc, pc.withLicenses(pc.licenses()));
        assertSame(pc, pc.withNested(pc.nested()));
    }

    @Test
    void withersPreserveDependenciesKnown() {
        PackageComponent pc = PackageComponent.of(
                ArtifactCoords.of("org.example", "foo", "1.0"), null, null, false);
        PackageComponent withLic = pc.withLicenses(List.of(LicenseInfo.spdx("Apache-2.0")));
        assertNotSame(pc, withLic);
        assertFalse(withLic.dependenciesKnown());

        PackageComponent child = PackageComponent.of(ArtifactCoords.of("g", "a", "1"), null, null);
        PackageComponent withNested = pc.withNested(List.of(child));
        assertNotSame(pc, withNested);
        assertFalse(withNested.dependenciesKnown());
    }

    @Test
    void componentIsSealedOverTwoKinds() {
        AssemblyComponent pkg = PackageComponent.of(ArtifactCoords.of("g", "a", "1"), null, null);
        AssemblyComponent file = new FileComponent("f", null, List.of());
        assertTrue(pkg instanceof PackageComponent);
        assertTrue(file instanceof FileComponent);
    }

    @Test
    void packageComponentDefaultsToNoProperties() {
        PackageComponent pc = new PackageComponent(X, "lib/x.jar", "h", List.of(), List.of(), true, null);
        assertTrue(pc.properties().isEmpty());
    }

    @Test
    void withPropertiesKeepsTheComponentId() {
        PackageComponent pc = PackageComponent.of(X, "lib/x.jar", "h");
        List<ComponentProperty> properties = List.of(new ComponentProperty("jboss-modules:exports", "true"));
        PackageComponent withProps = pc.withProperties(properties);
        assertEquals(pc.id(), withProps.id());
        assertEquals(properties, withProps.properties());
    }

    @Test
    void packageComponentCopiesThePropertyListDefensively() {
        List<ComponentProperty> properties = new ArrayList<>();
        properties.add(new ComponentProperty("jboss-modules:exports", "true"));
        PackageComponent pc = new PackageComponent(X, null, null, List.of(), List.of(), true, null, null, properties);
        properties.add(new ComponentProperty("jboss-modules:optional", "false"));
        assertEquals(1, pc.properties().size());
    }

    @Test
    void everyCopyMethodKeepsTheProperties() {
        List<ComponentProperty> properties = List.of(new ComponentProperty("jboss-modules:exports", "true"));
        PackageComponent copy = PackageComponent.of(X, "lib/x.jar", "h")
                .withProperties(properties)
                .withLicenses(List.of(LicenseInfo.spdx("Apache-2.0")))
                .withNested(List.of(PackageComponent.of(ArtifactCoords.of("org.example", "y", "1.0"), null, null)))
                .withDependenciesKnown(false);
        assertEquals(properties, copy.properties());
    }

    @Test
    void packageComponentDropsARepeatedPropertyKeepingOrder() {
        ComponentProperty a = new ComponentProperty("jboss-modules:module", "a");
        ComponentProperty b = new ComponentProperty("jboss-modules:module", "b");
        PackageComponent pc = PackageComponent.of(X, "lib/x.jar", "h").withProperties(List.of(a, b, a));
        assertEquals(List.of(a, b), pc.properties(), "one name keeps several values; a repeated pair is dropped");
    }
}
