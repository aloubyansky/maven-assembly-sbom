package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;
import java.util.Map;

/**
 * The predefined profiles.
 */
public final class Profiles {

    private static final List<String> NAMES = List.of("default", "licenses", "inventory", "generator-upgrade");

    private Profiles() {
    }

    public static Profile get(String name) {
        if (name != null) {
            switch (name) {
                case "default":
                    return new Profile(name,
                            List.of("inventory", "multiple-versions", "licenses", "identification", "locations"),
                            Map.of());
                case "licenses":
                    return new Profile(name, List.of("licenses"), Map.of());
                case "inventory":
                    return new Profile(name, List.of("inventory"), Map.of("inventory",
                            new ViewOptions(Map.of(InventoryView.INCLUDE_FILES, "false"))));
                case "generator-upgrade":
                    return new Profile(name,
                            List.of("inventory", "multiple-versions", "licenses", "identification", "locations",
                                    "dependencies"),
                            Map.of("licenses", new ViewOptions(Map.of(LicensesView.NORMALIZE_EXPRESSIONS, "false")),
                                    "identification",
                                    new ViewOptions(Map.of(IdentificationView.INCLUDE_CONFIDENCE, "true"))));
                default:
                    break;
            }
        }
        throw new IllegalArgumentException("Unknown profile '" + name + "'; available: " + String.join(", ", NAMES));
    }
}
