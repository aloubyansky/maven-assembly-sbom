package dev.cyberstamp.maven.assembly.sbom;

import java.util.Objects;

/**
 * A single name/value property attached to a {@link PackageComponent}.
 *
 * <p>
 * Mirrors a CycloneDX {@code property} element without depending on
 * CycloneDX types, so producers can attach arbitrary metadata (e.g. JBoss
 * Modules re-export flags) to the neutral component model; a renderer
 * converts it into the CycloneDX representation.
 * </p>
 *
 * @param name the property name; never {@code null}
 * @param value the property value; never {@code null}
 */
public record ComponentProperty(String name, String value) {

    /**
     * Requires both {@code name} and {@code value} to be non-null.
     */
    public ComponentProperty {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(value, "value");
    }
}
