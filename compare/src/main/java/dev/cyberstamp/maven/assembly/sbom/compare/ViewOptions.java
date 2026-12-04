package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.Map;

/**
 * Options of a view, as name to value.
 */
public record ViewOptions(Map<String, String> values) {

    public ViewOptions {
        values = Map.copyOf(values);
    }

    public static ViewOptions none() {
        return new ViewOptions(Map.of());
    }

    public boolean flag(String name, boolean defaultValue) {
        String v = values.get(name);
        return v == null ? defaultValue : Boolean.parseBoolean(v.trim());
    }
}
