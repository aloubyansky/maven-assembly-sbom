package dev.cyberstamp.maven.assembly.sbom.compare;

import java.util.List;

/**
 * Registry of the available views.
 */
public final class Views {

    private static final List<View> ALL = List.of(new InventoryView(), new MultipleVersionsView(),
            new LicensesView(), new IdentificationView(), new LocationsView(), new DependenciesView());

    private Views() {
    }

    public static View byId(String id) {
        return ALL.stream().filter(v -> v.id().equals(id)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown view '" + id + "'; available: "
                        + String.join(", ", ALL.stream().map(View::id).toList())));
    }
}
