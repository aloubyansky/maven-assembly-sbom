package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;
import java.util.Map;

/**
 * A named selection of views with their options.
 */
public record Profile(String name, List<String> viewIds, Map<String, ViewOptions> options) {

    public Profile {
        viewIds = List.copyOf(viewIds);
        options = Map.copyOf(options);
    }
}
