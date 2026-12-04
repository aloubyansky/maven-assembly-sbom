package dev.cyberstamp.maven.assembly.sbom.compare;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class ProfilesTest {

    @Test
    void defaultProfile() {
        assertEquals(List.of("inventory", "multiple-versions", "licenses", "identification", "locations"),
                Profiles.get("default").viewIds());
    }

    @Test
    void licensesProfile() {
        assertEquals(List.of("licenses"), Profiles.get("licenses").viewIds());
    }

    @Test
    void inventoryProfileExcludesFiles() {
        Profile p = Profiles.get("inventory");
        assertEquals(List.of("inventory"), p.viewIds());
        assertEquals(Map.of("includeFiles", "false"), p.options().get("inventory").values());
    }

    @Test
    void generatorUpgradeProfile() {
        Profile p = Profiles.get("generator-upgrade");
        assertEquals(List.of("inventory", "multiple-versions", "licenses", "identification", "locations",
                "dependencies"), p.viewIds());
        assertEquals(Map.of("normalizeExpressions", "false"), p.options().get("licenses").values());
        assertEquals(Map.of("includeConfidence", "true"), p.options().get("identification").values());
    }

    @Test
    void unknownProfileListsNames() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Profiles.get("nope"));
        assertTrue(e.getMessage().contains("default, licenses, inventory, generator-upgrade"), e.getMessage());
    }
}
